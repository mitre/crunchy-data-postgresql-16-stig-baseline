require 'securerandom'
require 'shellwords'

control 'SV-261952' do
  title 'PostgreSQL must generate audit records when security objects are deleted.'
  desc "The removal of security objects from the database/PostgreSQL would seriously degrade a system's
	information assurance posture. If such an event occurs, it must be logged."
  desc 'check', %q(Note: The following instructions use the PGDATA and PGLOG environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-I for PGLOG.

As the database administrator (shown here as "postgres"), create a test table stig_test, enable row level security, and create a policy by running the following SQL:

$ sudo su - postgres
$ psql -c "CREATE TABLE stig_test(id INT)"
$ psql -c "ALTER TABLE stig_test ENABLE ROW LEVEL SECURITY"
$ psql -c "CREATE POLICY lock_table ON stig_test USING ('postgres' = current_user)"

Drop the policy and disable row level security:

$ psql -c "DROP POLICY lock_table ON stig_test"
$ psql -c "ALTER TABLE stig_test DISABLE ROW LEVEL SECURITY"

As the database administrator (shown here as "postgres"), verify the security objects deletions were logged:

$ cat ${PGDATA?}/${PGLOG?}/<latest_log>
2024-03-30 14:54:18.991 UTC postgres postgres LOG: AUDIT: SESSION,11,1,DDL,DROP POLICY,,,DROP POLICY lock_table ON stig_test;,<none>
2024-03-30 14:54:42.373 UTC postgres postgres LOG: AUDIT: SESSION,12,1,DDL,ALTER TABLE,,,ALTER TABLE stig_test DISABLE ROW LEVEL SECURITY;,<none>

If audit records are not produced when security objects are dropped, this is a finding.)
  desc 'fix', "Note: The following instructions use the PGDATA and PGVER environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-H for PGVER.

PostgreSQL can be configured to audit these requests using pgaudit. Refer to supplementary content APPENDIX-B for documentation on installing pgaudit.

With pgaudit installed the following configurations can be made:

$ sudo su - postgres
$ vi ${PGDATA?}/postgresql.conf

Add the following parameters (or edit existing parameters):

pgaudit.log = 'ddl'

As the system administrator, reload the server with the new configuration:

$ sudo systemctl reload postgresql-${PGVER?}"
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000501-DB-000336'
  tag gid: 'V-261952'
  tag rid: 'SV-261952r1000861_rule'
  tag stig_id: 'CD16-00-010800'
  tag fix_id: 'F-65714r1000860_fix'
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

  marker = "saf_261952_#{SecureRandom.hex(6)}"
  setup = sql.query("CREATE TABLE #{marker}(id INT);", [input('pg_db')])
  describe setup do
    its('exit_status') { should eq 0 }
  end
  next unless setup.exit_status == 0

  changes = [
    "ALTER TABLE #{marker} ENABLE ROW LEVEL SECURITY;",
    "CREATE POLICY lock_table ON #{marker} USING ('postgres' = current_user);",
    "DROP POLICY lock_table ON #{marker};",
    "ALTER TABLE #{marker} DISABLE ROW LEVEL SECURITY;"
  ]
  begin
    changes.each do |statement|
      describe sql.query(statement, [input('pg_db')]) do
        its('exit_status') { should eq 0 }
      end
    end
  ensure
    describe sql.query("DROP TABLE #{marker};", [input('pg_db')]) do
      its('exit_status') { should eq 0 }
    end
  end

  describe command("grep -rF -- #{marker} #{Shellwords.escape(log_dir)}") do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/AUDIT: SESSION.*CREATE TABLE #{marker}/) }
    changes.each do |statement|
      its('stdout') { should match(/AUDIT: SESSION.*#{Regexp.escape(statement)}/) }
    end
    its('stdout') { should match(/AUDIT: SESSION.*DROP TABLE #{marker}/) }
  end
end
