control 'SV-261943' do
  title 'PostgreSQL must generate audit records when unsuccessful attempts to add privileges/permissions occur.'
  desc 'Failed attempts to change the permissions, privileges, and roles granted to users and roles must be tracked. Without an audit trail, unauthorized attempts to elevate or restrict privileges could go undetected.

In an SQL environment, adding permissions is typically done via the GRANT command, or, in the negative, the DENY command.

To aid in diagnosis, it is necessary to keep track of failed attempts in addition to the successful ones.'
  desc 'check', 'Note: The following instructions use the PGDATA and PGLOG environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-I for PGLOG.

As the database administrator (shown here as "postgres"), create a role "bob" and a test table by running the following SQL:

$ sudo su - postgres
$ psql -c "CREATE ROLE bob; CREATE TABLE test(id INT);"

Set current role to "bob" and attempt to modify privileges:

$ psql -c "SET ROLE bob; GRANT ALL PRIVILEGES ON test TO bob;"

As the database administrator (shown here as "postgres"), verify the unsuccessful attempt was logged:

$ sudo su - postgres
$ cat ${PGDATA?}/${PGLOG?}/<latest_log>
2024-07-14 18:12:23.208 EDT postgres postgres ERROR: permission denied for relation test
2024-07-14 18:12:23.208 EDT postgres postgres STATEMENT: GRANT ALL PRIVILEGES ON test TO bob;

If audit logs are not generated when unsuccessful attempts to add privileges/permissions occur, this is a finding.'
  desc 'fix', 'Configure PostgreSQL to produce audit records when unsuccessful attempts to add privileges occur.

All denials are logged by default if logging is enabled. To ensure logging is enabled, review supplementary content
APPENDIX-C for instructions on enabling logging.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000495-DB-000327'
  tag gid: 'V-261943'
  tag rid: 'SV-261943r1000834_rule'
  tag stig_id: 'CD16-00-009900'
  tag fix_id: 'F-65705r1000833_fix'
  tag cci: ['CCI-000172']
  tag nist: ['AU-12 c']

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))
  marker = postgres_audit_identifier('SV-261943')
  role = "#{marker}_role"
  table = "#{marker}_table"
  audit = postgres_audit_probe(
    'SV-261943', sql, marker,
    setup: [
      ["CREATE ROLE #{role} NOLOGIN;", /CREATE ROLE/],
      ["CREATE TABLE #{table}(id INT);", /CREATE TABLE/]
    ],
    probes: [
      ["SET ROLE #{role}; GRANT ALL PRIVILEGES ON #{table} TO #{role};", /ERROR:\s+permission denied for (relation|table) #{table}/, false]
    ],
    cleanup: [
      ["DROP TABLE IF EXISTS #{table};", /DROP TABLE/],
      ["DROP ROLE IF EXISTS #{role};", /DROP ROLE/]
    ],
    audit_patterns: [/permission denied for (relation|table) #{table}/]
  )

  describe audit do
    its('setup_errors') { should be_empty }
    its('probe_errors') { should be_empty }
    its('cleanup_errors') { should be_empty }
    its('audit_errors') { should be_empty }
  end
end
