require 'shellwords'
require 'uri'
require 'base64'

# Keep command status alongside query output. Some postgres_session versions
# expose exit_status without populating it, which can hide a failed query.
class PostgresqlQueryResult
  attr_reader :output, :exit_status

  def initialize(output, exit_status, description)
    @output = output
    @exit_status = exit_status
    @description = description
  end

  def lines
    output.lines.map(&:strip)
  end

  def to_s
    @description
  end
end

# A psql-backed session that reports command failures without exposing its URI.
class PostgresqlSession < Inspec.resource(1)
  name 'postgresql_session'
  supports platform: 'unix'
  supports platform: 'windows'
  desc 'Run a PostgreSQL query with explicit database context and command status.'

  def initialize(user, password, host = 'localhost', port = 5432)
    super()
    @user = user
    @password = password
    @host = host
    @port = port
  end

  def query(statement, database)
    databases = Array(database)
    raise ArgumentError, 'A query must name exactly one database' unless databases.length == 1 && !databases.first.to_s.empty?

    database = databases.first.to_s
    cmd = inspec.os.windows? ? windows_command(statement, database) : unix_command(statement, database)
    # Encoded PowerShell contains the connection password; redact all of it.
    redaction = inspec.os.windows? ? /\A[\s\S]*\z/ : %r{(postgresql://)[^@]*(@)}
    result = inspec.command(cmd, redact_regex: redaction)
    output = result.exit_status.zero? ? result.stdout.strip : [result.stdout, result.stderr].join("\n").strip
    [@password.to_s, uri_component(@password), @password.to_s.gsub("'", "''")].reject(&:empty?).uniq.each do |secret|
      output = output.gsub(secret, '[REDACTED]')
    end
    # The query description deliberately excludes connection credentials.
    PostgresqlQueryResult.new(output, result.exit_status, "PostgreSQL query in #{database}: #{statement}")
  rescue StandardError => e
    raise if e.is_a?(ArgumentError)

    # Transport exceptions may contain a raw command; do not expose its URI.
    PostgresqlQueryResult.new("PostgreSQL command failed (#{e.class})", 1, "PostgreSQL query in #{database}: #{statement}")
  end

  private

  def unix_command(statement, database)
    host = @host.to_s.include?(':') && !@host.to_s.start_with?('[') ? "[#{@host}]" : @host
    uri = "postgresql://#{uri_component(@user)}:#{uri_component(@password)}@#{host}:#{@port}/#{uri_component(database)}"
    "psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 --tuples-only --no-align --dbname=#{Shellwords.escape(uri)} --command=#{Shellwords.escape(statement)}"
  end

  def windows_command(statement, database)
    arguments = ['--no-psqlrc', '--no-password', '--set=ON_ERROR_STOP=1', '--tuples-only', '--no-align',
                 "--host=#{@host}", "--port=#{@port}", "--username=#{@user}", "--dbname=#{database}", "--command=#{statement}"]
    # Single-quoted PowerShell arguments preserve $, backticks, and quotes as
    # data. Separate script lines keep the password out of invocation errors.
    script = [
      "$psql = Get-Command psql.exe -ErrorAction SilentlyContinue",
      "if ($null -eq $psql) { [Console]::Error.WriteLine('psql.exe was not found'); exit 1 }",
      "$env:PGPASSWORD = #{powershell_literal(@password)}",
      "& $psql.Source #{arguments.map { |argument| powershell_literal(argument) }.join(' ')}",
      '$code = $LASTEXITCODE; if ($null -eq $code) { $code = 1 }; exit $code',
    ].join("\n")
    "powershell.exe -NoProfile -NonInteractive -EncodedCommand #{Base64.strict_encode64(script.encode('UTF-16LE'))}"
  end

  def powershell_literal(value)
    "'#{value.to_s.gsub("'", "''")}'"
  end

  def uri_component(value)
    URI.encode_www_form_component(value.to_s).gsub('+', '%20')
  end
end
