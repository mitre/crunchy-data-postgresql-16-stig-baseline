control 'SV-261925' do
  title 'PostgreSQL must produce audit records of its enforcement of access restrictions associated with changes
	to the configuration of PostgreSQL or database(s).'
  desc 'Without auditing the enforcement of access restrictions against changes to configuration, it would be
	difficult to identify attempted attacks and an audit trail would not be available for forensic investigation for
	after-the-fact actions.

Enforcement actions are the methods or mechanisms used to prevent unauthorized changes to configuration settings.
Enforcement action methods may be as simple as denying access to a file based on the application of file permissions
(access restriction). Audit items may consist of lists of actions blocked by access restrictions or changes
identified after the fact.'
  desc 'check', %q(Note: The following instructions use the PGDATA environment variable. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-I for PGLOG.

To verify that system denies are logged when unprivileged users attempt to change database configuration, as the database administrator (shown here as "postgres"), run the following commands:

$ sudo su - postgres
$ psql

Create a role with no privileges, change the current role to that user, and attempt to change a configuration by running the following SQL:

CREATE ROLE bob;
SET ROLE bob;
SET pgaudit.role='test';
RESET ROLE;
DROP ROLE bob;

Check ${PGLOG?} (use the latest log):

$ cat ${PGDATA?}/${PGLOG?}/postgresql-Thu.log
< 2024-01-28 17:57:34.092 UTC bob postgres: >ERROR: permission denied to set parameter "pgaudit.role"
< 2024-01-28 17:57:34.092 UTC bob postgres: >STATEMENT: SET pgaudit.role='test';

If the denial is not logged, this is a finding.

By default PostgreSQL configuration files are owned by the Postgres user and cannot be edited by nonprivileged users:

$ ls -la ${PGDATA?} | grep postgresql.conf
-rw-------. 1 postgres postgres 21758 Jan 22 10:27 postgresql.conf

If postgresql.conf is not owned by the database owner and does not have read and write permissions for the owner, this is a finding.)
  desc 'fix', 'Enable logging.

All denials are logged by default if logging is enabled. To ensure logging is enabled, see the instructions in the supplementary content APPENDIX-C.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000381-DB-000361'
  tag gid: 'V-261925'
  tag rid: 'SV-261925r1000780_rule'
  tag stig_id: 'CD16-00-007900'
  tag fix_id: 'F-65687r1000779_fix'
  tag cci: ['CCI-001814', 'CCI-003938']
  tag nist: ['CM-5 (1)', 'CM-5 (1) (b)']

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  if directory(input('pg_audit_log_dir')).exist?
    marker = postgres_audit_identifier('SV-261925')
    result = postgres_audit_probe('SV-261925', sql, marker,
                                  setup: [["CREATE ROLE #{marker};", /CREATE ROLE/]],
                                  probes: [["SET ROLE #{marker}; SET pgaudit.role = '#{marker}';", /ERROR:\s+permission denied to set parameter "pgaudit.role"/, false]],
                                  cleanup: [["DROP ROLE IF EXISTS #{marker};", /DROP ROLE/]],
                                  audit_patterns: [/permission denied to set parameter ["']{1,2}pgaudit\.role["']{1,2}/])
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
