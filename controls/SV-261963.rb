control 'SV-261963' do
  title 'PostgreSQL must generate audit records when unsuccessful accesses to objects occur.'
  desc 'Without tracking all or selected types of access to all or selected objects (tables, views, procedures, functions, etc.), it would be difficult to establish, correlate, and investigate the events relating to an incident or identify those responsible for one.

In an SQL environment, types of access include, but are not limited to:
SELECT
INSERT
UPDATE
DELETE
EXECUTE

To aid in diagnosis, it is necessary to keep track of failed attempts in addition to the successful ones.'
  desc 'check', 'Note: The following instructions use the PGDATA and PGLOG environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-I for PGLOG.

As the database administrator (shown here as "postgres"), create a schema, test_schema, create a table, test_table, within test_schema, and insert a value:

$ sudo su - postgres
$ psql -c "CREATE SCHEMA test_schema"
$ psql -c "CREATE TABLE test_schema.test_table(id INT)"
$ psql -c "INSERT INTO test_schema.test_table(id) VALUES (0)"

Create a role "bob" and attempt to SELECT, INSERT, UPDATE, and DROP from the test table:

$ psql -c "CREATE ROLE BOB"
$ psql -c "SET ROLE bob; SELECT * FROM test_schema.test_table"

$ psql -c "SET ROLE bob; INSERT INTO test_schema.test_table VALUES (0)"
$ psql -c "SET ROLE bob; UPDATE test_schema.test_table SET id = 1 WHERE id = 0"
$ psql -c "SET ROLE bob; DROP TABLE test_schema.test_table"
$ psql -c "SET ROLE bob; DROP SCHEMA test_schema"

As the database administrator (shown here as "postgres"), review PostgreSQL/database security and audit settings to verify that audit records are created for unsuccessful attempts at the specified access to the specified objects:

$ sudo su - postgres
$ cat ${PGDATA?}/${PGLOG?}/<latest_log>
2024-03-30 17:23:41.254 EDT postgres postgres ERROR: permission denied for schema test_schema at character 15
2024-03-30 17:23:41.254 EDT postgres postgres STATEMENT: SELECT * FROM test_schema.test_table;
2024-03-30 17:23:53.973 EDT postgres postgres ERROR: permission denied for schema test_schema at character 13
2024-03-30 17:23:53.973 EDT postgres postgres STATEMENT: INSERT INTO test_schema.test_table VALUES (0);
2024-03-30 17:24:32.647 EDT postgres postgres ERROR: permission denied for schema test_schema at character 8
2024-03-30 17:24:32.647 EDT postgres postgres STATEMENT: UPDATE test_schema.test_table SET id = 1 WHERE id = 0;
2024-03-30 17:24:46.197 EDT postgres postgres ERROR: permission denied for schema test_schema
2024-03-30 17:24:46.197 EDT postgres postgres STATEMENT: DROP TABLE test_schema.test_table;
2024-03-30 17:24:51.582 EDT postgres postgres ERROR: must be owner of schema test_schema
2024-03-30 17:24:51.582 EDT postgres postgres STATEMENT: DROP SCHEMA test_schema;

If any of the above steps did not create audit records for SELECT, INSERT, UPDATE, and DROP, this is a finding.'
  desc 'fix', 'Configure PostgreSQL to produce audit records when unsuccessful attempts to access objects occur.

All errors and denials are logged if logging is enabled. To ensure logging is enabled, see the instructions in the supplementary content APPENDIX-C.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000507-DB-000357'
  tag gid: 'V-261963'
  tag rid: 'SV-261963r1000894_rule'
  tag stig_id: 'CD16-00-011900'
  tag fix_id: 'F-65725r1000893_fix'
  tag cci: ['CCI-000172']
  tag nist: ['AU-12 c']

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  if directory(input('pg_audit_log_dir')).exist?
    marker = postgres_audit_identifier('SV-261963')
    schema = "#{marker}_schema"
    table = "#{schema}.probe"
    result = postgres_audit_probe('SV-261963', sql, marker,
                                  setup: [["CREATE ROLE #{marker};", /CREATE ROLE/],
                                          ["CREATE SCHEMA #{schema};", /CREATE SCHEMA/],
                                          ["CREATE TABLE #{table}(id int);", /CREATE TABLE/],
                                          ["INSERT INTO #{table} VALUES (0);", /INSERT 0 1/]],
                                  probes: [["SET ROLE #{marker}; SELECT * FROM #{table};", /ERROR:\s+permission denied for schema #{schema}/, false],
                                           ["SET ROLE #{marker}; INSERT INTO #{table} VALUES (1);", /ERROR:\s+permission denied for schema #{schema}/, false],
                                           ["SET ROLE #{marker}; UPDATE #{table} SET id = 1;", /ERROR:\s+permission denied for schema #{schema}/, false],
                                           ["SET ROLE #{marker}; DROP TABLE #{table};", /ERROR:\s+permission denied for schema #{schema}/, false],
                                           ["SET ROLE #{marker}; DROP SCHEMA #{schema};", /ERROR:\s+must be owner of schema #{schema}/, false]],
                                  cleanup: [["DROP SCHEMA IF EXISTS #{schema} CASCADE;", /DROP SCHEMA/], ["DROP ROLE IF EXISTS #{marker};", /DROP ROLE/]],
                                  audit_patterns: [/#{marker}_1[\s\S]*permission denied for schema #{schema}/,
                                                   /#{marker}_2[\s\S]*permission denied for schema #{schema}/,
                                                   /#{marker}_3[\s\S]*permission denied for schema #{schema}/,
                                                   /#{marker}_4[\s\S]*permission denied for schema #{schema}/,
                                                   /#{marker}_5[\s\S]*must be owner of schema #{schema}/])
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
