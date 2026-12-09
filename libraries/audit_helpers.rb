require 'securerandom'
require 'shellwords'
require 'csv'

# Audit checks create their own objects, exercise one operation at a time, and
# remove those objects using the administrator session even when a probe fails.
class PostgresqlAuditProbe
  class Result
    attr_accessor :setup_errors, :probe_errors, :cleanup_errors, :audit_errors

    def initialize(label)
      @label = label
      @setup_errors = []
      @probe_errors = []
      @cleanup_errors = []
      @audit_errors = []
    end

    def to_s
      "PostgreSQL audit probe #{@label}"
    end
    alias inspect to_s
  end

  def initialize(context, label, sql, database, log_directory, marker)
    @context = context
    @label = label
    @sql = sql
    @database = database
    @log_directory = log_directory
    @marker = marker
    @read_sequence = 0
  end

  def run(setup:, probes:, cleanup:, audit_patterns:, command_probe: nil)
    result = Result.new(@label)
    offsets, error = log_offsets
    result.audit_errors << error if error
    begin
      setup.each_with_index do |(statement, expected), index|
        query = @sql.query(statement, [@database])
        unless query.exit_status == 0 && query.output.match?(expected)
          result.setup_errors << "Setup statement #{index + 1} failed (exit #{query.exit_status})."
          break
        end
      end
      if result.setup_errors.empty?
        probes.each_with_index do |(statement, expected, succeeds), index|
          # Deliberate SQL failures are separate from setup and cleanup. The
          # application name also ties server error records to this probe.
          query = @sql.query("SET application_name = '#{@marker}_#{index + 1}'; #{statement}", [@database])
          status_matches = succeeds ? query.exit_status == 0 : query.exit_status != 0
          unless status_matches && query.output.match?(expected)
            result.probe_errors << "Probe statement #{index + 1} did not produce its expected result (exit #{query.exit_status})."
          end
        end
        if command_probe
          probe = @context.command(command_probe.fetch(:command))
          output = "#{probe.stdout}\n#{probe.stderr}"
          unless probe.exit_status != 0 && output.match?(command_probe.fetch(:expected))
            result.probe_errors << 'The negative-login client did not report the expected authentication failure.'
          end
        end
      else
        result.probe_errors << 'Probes were not run because setup failed.'
      end
    rescue StandardError => e
      result.probe_errors << "The audit probe could not complete (#{e.class})."
    ensure
      cleanup.each_with_index do |(statement, expected), index|
        begin
          query = @sql.query(statement, [@database])
          unless query.exit_status == 0 && query.output.match?(expected)
            result.cleanup_errors << "Cleanup statement #{index + 1} failed (exit #{query.exit_status})."
          end
        rescue StandardError => e
          result.cleanup_errors << "Cleanup statement #{index + 1} could not complete (#{e.class})."
        end
      end
    end
    if error.nil? && result.setup_errors.empty?
      # The collector writes asynchronously. Read only bytes added after the
      # initial snapshot so an old event cannot satisfy this run's assertion.
      missing = audit_patterns
      correlated = []
      10.times do |attempt|
        records, read_error = appended_logs(offsets)
        if read_error
          result.audit_errors << read_error
          break
        end
        correlated = records.select { |record| record.include?(@marker) }
        missing = audit_patterns.reject { |pattern| correlated.any? { |record| record.match?(pattern) } }
        break if missing.empty? && !correlated.empty?
        sleep 0.2 if attempt < 9
      end
      result.audit_errors << "#{missing.length} expected current-run audit event(s) were not found." unless missing.empty?
      if correlated.to_a.empty?
        result.audit_errors << 'Current-run log records did not contain this probe identifier.'
      end
    end
    result
  end

  private

  def fresh_command(statement)
    # Train caches inspection commands by their literal text. These reads follow
    # state-changing probes, so each must observe the current filesystem.
    @read_sequence += 1
    @context.command("#{statement} # audit #{@marker} read #{@read_sequence}")
  end

  def log_offsets
    directory = Shellwords.escape(@log_directory)
    query = fresh_command("find #{directory} -maxdepth 1 -type f \\( -name '*.log' -o -name '*.csv' \\) -exec stat -c '%i %s %n' -- {} +")
    return [{}, 'Could not enumerate PostgreSQL audit log files.'] unless query.exit_status == 0

    offsets = {}
    query.stdout.lines.each do |line|
      inode, size, path = line.strip.split(' ', 3)
      next unless path && inode.match?(/\A\d+\z/) && size.match?(/\A\d+\z/)

      offsets[path] = [inode, size.to_i]
    end
    [offsets, nil]
  end

  def csv_records(text)
    # The snapshot can land in the middle of a CSV row. PostgreSQL starts each
    # new record with log_time; retain complete new records, including multiline
    # fields, while ignoring an initial fragment or a still-being-written tail.
    chunks = []
    text.each_line do |line|
      chunks << +'' if line.match?(/\A\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? [^,\r\n]+,/)
      chunks.last << line unless chunks.empty?
    end
    chunks.filter_map do |chunk|
      begin
        row = CSV.parse_line(chunk)
        next unless row && row.length >= 23 && row[3].to_s.match?(/\A\d+\z/)

        [row[22], row[11], row[13], row[19]].compact.join(' ')
      rescue CSV::MalformedCSVError
        nil
      end
    end
  end

  def appended_logs(offsets)
    current, error = log_offsets
    return ['', error] if error

    records = []
    bytes_read = 0
    current.each do |path, (inode, size)|
      previous_inode, previous_size = offsets.fetch(path, [nil, 0])
      start = inode == previous_inode && size >= previous_size ? previous_size : 0
      next if size == start

      # Bound reads on a busy server; never copy entire historical log trees.
      length = [size - start, 1_048_576].min
      read = fresh_command("dd if=#{Shellwords.escape(path)} bs=65536 iflag=skip_bytes,count_bytes skip=#{start} count=#{length} status=none")
      return ['', 'Could not read newly written PostgreSQL audit log bytes.'] unless read.exit_status == 0

      bytes_read += read.stdout.bytesize
      if path.end_with?('.csv')
        records.concat(csv_records(read.stdout))
      else
        records.concat(read.stdout.lines)
      end
      break if bytes_read >= 4_194_304
    end
    [records, nil]
  end
end

module PostgresqlAuditHelpers
  def postgres_audit_identifier(control_id)
    "saf_#{control_id.delete('^0-9')}_#{SecureRandom.hex(6)}"
  end

  def postgres_audit_probe(label, sql, marker, **statements)
    PostgresqlAuditProbe.new(self, label, sql, input('pg_db'), input('pg_audit_log_dir'), marker).run(**statements)
  end
end

class ::Inspec::ProfileContext
  include PostgresqlAuditHelpers
end

# Control blocks execute in an Inspec::Rule context, while profile-level helpers
# can also be called during profile loading.
class ::Inspec::Rule
  include PostgresqlAuditHelpers
end
