require 'securerandom'
require 'shellwords'

control 'SV-261864' do
  title 'PostgreSQL must generate audit records when unsuccessful attempts to retrieve privileges/permissions
	occur.'
  desc 'Under some circumstances, it may be useful to monitor who/what is reading privilege/permission/role
	information. Therefore, it must be possible to configure auditing to do this. PostgreSQLs typically make such
		information available through views or functions.

This requirement addresses explicit requests for privilege/permission/role membership information. It does not refer
to the implicit retrieval of privileges/permissions/role memberships that PostgreSQL continually performs to
determine if any and every action on the database is permitted.

To aid in diagnosis, it is necessary to keep track of failed attempts in addition to the successful ones.'
  desc 'check', 'Note: The following instructions use the PGLOG environment variables. Refer to supplementary content APPENDIX-I for instructions on configuring PGLOG.

As the database administrator (shown here as "postgres"), create a role "bob" by running the following SQL:

$ sudo su - postgres
$ psql -c "CREATE ROLE bob"

Attempt to retrieve information from the pg_authid table:

$ psql -c "SET ROLE bob; SELECT * FROM pg_authid"
$ psql -c "DROP ROLE bob;"

As the database administrator (shown here as "postgres"), verify the event was logged in PGLOG:

$ sudo su - postgres
$ cat ${PGLOG?}/<latest_log>
< 2024-02-13 16:49:58.864 UTC postgres postgres ERROR: > permission denied for relation pg_authid
< 2024-02-13 16:49:58.864 UTC postgres postgres STATEMENT: > SELECT * FROM pg_authid

If the above steps cannot verify that audit records are produced when PostgreSQL denies retrieval of privileges/permissions/role memberships, this is a finding.'
  desc 'fix', 'Configure PostgreSQL to produce audit records when unsuccessful attempts to access privileges occur.

All denials are logged if logging is enabled. To ensure logging is enabled, see the instructions in the supplementary content APPENDIX-C.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000091-DB-000325'
  tag gid: 'V-261864'
  tag rid: 'SV-261864r1000597_rule'
  tag stig_id: 'CD16-00-000800'
  tag fix_id: 'F-65626r1000596_fix'
  tag cci: ['CCI-000172']
  tag nist: ['AU-12 c']

  sql = postgres_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))
  connected = begin
    sql.query('SELECT 1;', [input('pg_db')]).exit_status == 0
  rescue Inspec::Exceptions::ResourceFailed
    false
  end
  only_if('Could not query PostgreSQL. Check the connection inputs and database access.') { connected }
  next unless connected

  log_dir = input('pg_audit_log_dir')
  logs_available = directory(log_dir).exist?
  only_if("PostgreSQL audit log directory #{log_dir} is unavailable") { logs_available }
  next unless logs_available

  marker = "saf_261864_#{SecureRandom.hex(6)}"
  setup = sql.query("CREATE ROLE #{marker};", [input('pg_db')])
  describe setup do
    its('exit_status') { should eq 0 }
  end
  next unless setup.exit_status == 0

  begin
    # LIMIT 0 checks access without returning password hashes if the read succeeds.
    statement = "SET ROLE #{marker}; SELECT * FROM pg_authid LIMIT 0;"
    describe sql.query(statement, [input('pg_db')]) do
      its('exit_status') { should_not eq 0 }
      its('output') { should match(/ERROR:\s+permission denied for (?:table|relation) pg_authid/) }
    end
  ensure
    describe sql.query("DROP ROLE #{marker};", [input('pg_db')]) do
      its('exit_status') { should eq 0 }
    end
  end

  describe command("grep -rF -- #{marker} #{Shellwords.escape(log_dir)}") do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/(?:STATEMENT:|ERROR,42501,).*#{Regexp.escape(statement)}/) }
  end
end
