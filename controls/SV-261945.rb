require 'securerandom'
require 'shellwords'

control 'SV-261945' do
  title 'PostgreSQL must generate audit records when unsuccessful attempts to modify privileges/permissions occur.'
  desc 'Failed attempts to change the permissions, privileges, and roles granted to users and roles must be tracked. Without an audit trail, unauthorized attempts to elevate or restrict privileges could go undetected.

In an SQL environment, modifying permissions is typically done via the GRANT, REVOKE, and DENY commands.

To aid in diagnosis, it is necessary to keep track of failed attempts in addition to the successful ones.'
  desc 'check', 'Note: The following instructions use the PGDATA and PGLOG environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-I for PGLOG.

As the database administrator (shown here as "postgres"), create a role "bob" and a test table by running the following SQL:

$ sudo su - postgres
$ psql -c "CREATE ROLE bob; CREATE TABLE test(id INT)"

Set current role to "bob" and attempt to modify privileges:

$ psql -c "SET ROLE bob; GRANT ALL PRIVILEGES ON test TO bob;"
$ psql -c "SET ROLE bob; REVOKE ALL PRIVILEGES ON test FROM bob;"

As the database administrator (shown here as "postgres"), verify the unsuccessful attempt was logged:

$ sudo su - postgres
$ cat ${PGDATA?}/${PGLOG?}/<latest_log>
2024-07-14 18:12:23.208 EDT postgres postgres ERROR: permission denied for relation test
2024-07-14 18:12:23.208 EDT postgres postgres STATEMENT: GRANT ALL PRIVILEGES ON test TO bob;
2024-07-14 18:14:52.895 EDT postgres postgres ERROR: permission denied for relation test
2024-07-14 18:14:52.895 EDT postgres postgres STATEMENT: REVOKE ALL PRIVILEGES ON test FROM bob;

If audit logs are not generated when unsuccessful attempts to modify privileges/permissions occur, this is a finding.'
  desc 'fix', 'Configure PostgreSQL to produce audit records when unsuccessful attempts to modify privileges occur.

All denials are logged by default if logging is enabled. To ensure logging is enabled, see the instructions in the supplementary content APPENDIX-C.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000495-DB-000329'
  tag gid: 'V-261945'
  tag rid: 'SV-261945r1000840_rule'
  tag stig_id: 'CD16-00-010100'
  tag fix_id: 'F-65707r1000839_fix'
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

  marker = "saf_261945_#{SecureRandom.hex(6)}"
  table = "#{marker}_table"
  setup = sql.query("CREATE ROLE #{marker}; CREATE TABLE #{table}(id INT);", [input('pg_db')])
  describe setup do
    its('exit_status') { should eq 0 }
  end
  next unless setup.exit_status == 0

  attempts = ["GRANT ALL PRIVILEGES ON #{table} TO #{marker};", "REVOKE ALL PRIVILEGES ON #{table} FROM #{marker};"]
  begin
    attempts.each do |statement|
      describe sql.query("SET ROLE #{marker}; #{statement}", [input('pg_db')]) do
        its('exit_status') { should_not eq 0 }
        its('output') { should match(/ERROR:\s+permission denied for (relation|table) #{table}/) }
      end
    end
  ensure
    describe sql.query("DROP TABLE #{table}; DROP ROLE #{marker};", [input('pg_db')]) do
      its('exit_status') { should eq 0 }
    end
  end

  describe command("grep -rF -- #{marker} #{Shellwords.escape(log_dir)}") do
    its('exit_status') { should eq 0 }
    attempts.each do |statement|
      its('stdout') { should match(/(?:STATEMENT:|ERROR,42501,).*#{Regexp.escape(statement)}/) }
    end
  end
end
