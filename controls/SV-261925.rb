require 'securerandom'
require 'shellwords'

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

  marker = "saf_261925_#{SecureRandom.hex(6)}"
  setup = sql.query("CREATE ROLE #{marker};", [input('pg_db')])
  describe setup do
    its('exit_status') { should eq 0 }
  end
  next unless setup.exit_status == 0

  begin
    statement = "SET ROLE #{marker}; SET pgaudit.role='test';"
    describe sql.query(statement, [input('pg_db')]) do
      its('exit_status') { should_not eq 0 }
      its('output') { should match(/ERROR:\s+permission denied to set parameter "pgaudit\.role"/) }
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
