# frozen_string_literal: true

# TEMPORARY SHIM -- remove once inspec-core exposes exit_status correctly.
#
# Inspec::Resources::Lines is a single class that three core resource files
# reopen: cassandradb_session.rb, mysql_session.rb and postgres_session.rb.
# lib/inspec/resources.rb requires postgres_session LAST, and its initialize
# accepts the exit_status argument but never assigns it. We fix that locally
# so that we can write tests that will notice if we couldn't reach the Postgres
# instance at all, instead of reporting them as false positives/negatives.
#
# The maintainers intend to open a PR against InSpec to fix this in the
# canonical resources; until then, we shim it.

require 'inspec/resources/postgres_session'

# Restores the exit_status that Inspec::Resources::Lines#initialize discards.
module SafLinesExitStatus
  def initialize(raw, desc, exit_status)
    super
    @exit_status = exit_status
  end
end

::Inspec::Resources::Lines.prepend(SafLinesExitStatus)
