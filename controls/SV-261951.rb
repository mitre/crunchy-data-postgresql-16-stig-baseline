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

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  if directory(input('pg_audit_log_dir')).exist?
    marker = postgres_audit_identifier('SV-261951')
    victim = "#{marker}_victim"
    result = postgres_audit_probe('SV-261951', sql, marker,
                                  setup: [["CREATE ROLE #{marker};", /CREATE ROLE/], ["CREATE ROLE #{victim};", /CREATE ROLE/]],
                                  probes: [["SET ROLE #{marker}; DROP ROLE #{victim};", /ERROR:\s+permission denied to drop role/, false]],
                                  cleanup: [["DROP ROLE IF EXISTS #{victim};", /DROP ROLE/], ["DROP ROLE IF EXISTS #{marker};", /DROP ROLE/]],
                                  audit_patterns: [/permission denied to drop role/])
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
