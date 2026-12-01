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

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  if directory(input('pg_audit_log_dir')).exist?
    marker = postgres_audit_identifier('SV-261952')
    table = "#{marker}_table"
    policy = "#{marker}_policy"
    result = postgres_audit_probe('SV-261952', sql, marker,
                                  setup: [["CREATE TABLE #{table}(id int);", /CREATE TABLE/]],
                                  probes: [["ALTER TABLE #{table} ENABLE ROW LEVEL SECURITY;", /ALTER TABLE/, true],
                                           ["CREATE POLICY #{policy} ON #{table} USING (false);", /CREATE POLICY/, true],
                                           ["DROP POLICY #{policy} ON #{table};", /DROP POLICY/, true],
                                           ["ALTER TABLE #{table} DISABLE ROW LEVEL SECURITY;", /ALTER TABLE/, true],
                                           ["DROP TABLE #{table};", /DROP TABLE/, true]],
                                  cleanup: [["DROP TABLE IF EXISTS #{table};", /DROP TABLE/]],
                                  # pgAudit with its extension installed includes object type/name columns.
                                  # Match the operation and unique object, not a fixed number of CSV fields.
                                  audit_patterns: [/AUDIT:.*CREATE TABLE[^\r\n]*#{table}/,
                                                   /AUDIT:.*ALTER TABLE #{table} ENABLE ROW LEVEL SECURITY/,
                                                   /AUDIT:.*CREATE POLICY #{policy} ON #{table}/,
                                                   /AUDIT:.*DROP POLICY #{policy} ON #{table}/,
                                                   /AUDIT:.*ALTER TABLE #{table} DISABLE ROW LEVEL SECURITY/,
                                                   /AUDIT:.*DROP TABLE #{table}/])
    describe result do
      its('setup_errors') { should be_empty }
      its('probe_errors') { should be_empty }
      its('cleanup_errors') { should be_empty }
      its('audit_errors') { should be_empty }
    end
  else
    describe 'PostgreSQL audit log directory' do
      skip "Audit log evidence is unavailable at #{input('pg_audit_log_dir')}. Verify the configured log destination and review this control manually."
    end
  end
end
