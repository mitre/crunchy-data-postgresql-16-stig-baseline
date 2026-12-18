require 'securerandom'
require 'shellwords'

control 'SV-261951' do
  title 'PostgreSQL must generate audit records when unsuccessful attempts to delete privileges/permissions occur.'
  desc 'Failed attempts to change the permissions, privileges, and roles granted to users and roles must be tracked. Without an audit trail, unauthorized attempts to elevate or restrict privileges could go undetected.

In an SQL environment, deleting permissions is typically done via the REVOKE or DENY command.

To aid in diagnosis, it is necessary to keep track of failed attempts in addition to the successful ones.'
  desc 'check', 'Note: The following instructions use the PGDATA and PGLOG environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-I for PGLOG.

As the database administrator (shown here as "postgres"), create the roles "joe" and "bob" with LOGIN by running the following SQL:

$ sudo su - postgres
$ psql -c "CREATE ROLE joe LOGIN"
$ psql -c "CREATE ROLE bob LOGIN"

Set current role to "bob" and attempt to alter the role "joe":

$ psql -c "SET ROLE bob; ALTER ROLE joe NOLOGIN;"

As the database administrator (shown here as "postgres"), verify the denials are logged:

$ sudo su - postgres
$ cat ${PGDATA?}/${PGLOG?}/<latest_log>
< 2024-03-17 11:28:10.004 UTC bob 56eacd05.cda postgres: >ERROR: permission denied to alter role
< 2024-03-17 11:28:10.004 UTC bob 56eacd05.cda postgres: >STATEMENT: ALTER ROLE joe;

If audit logs are not generated when unsuccessful attempts to delete privileges/permissions occur, this is a finding.'
  desc 'fix', 'Configure PostgreSQL to produce audit records when unsuccessful attempts to delete privileges occur.

All denials are logged if logging is enabled. To ensure logging is enabled, review supplementary content APPENDIX-C
for instructions on enabling logging.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000499-DB-000331'
  tag gid: 'V-261951'
  tag rid: 'SV-261951r1000858_rule'
  tag stig_id: 'CD16-00-010700'
  tag fix_id: 'F-65713r1000857_fix'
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

  marker = "saf_261951_#{SecureRandom.hex(6)}"
  target = "#{marker}_target"
  setup = sql.query("CREATE ROLE #{marker}; CREATE ROLE #{target};", [input('pg_db')])
  describe setup do
    its('exit_status') { should eq 0 }
  end
  next unless setup.exit_status == 0

  # Keep LOGIN confined to this transaction, even if the privilege change succeeds.
  begin
    describe sql.query("BEGIN; ALTER ROLE #{target} LOGIN; SET ROLE #{marker}; ALTER ROLE #{target} NOLOGIN; ROLLBACK;", [input('pg_db')]) do
      its('exit_status') { should_not eq 0 }
      its('output') { should match(/ERROR:\s+permission denied to alter role/) }
    end
  ensure
    describe sql.query("DROP ROLE #{target}, #{marker};", [input('pg_db')]) do
      its('exit_status') { should eq 0 }
    end
  end

  describe command("grep -rF -- #{marker} #{Shellwords.escape(log_dir)}") do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/(?:STATEMENT:|ERROR,42501,).*ALTER ROLE #{target} NOLOGIN/) }
  end
end
