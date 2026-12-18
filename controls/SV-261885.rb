require 'cgi'

control 'SV-261885' do
  title 'The role(s)/group(s) used to modify database structure (including but not necessarily limited to tables, indexes, storage, etc.) and logic modules (stored procedures, functions, triggers, links to software external to PostgreSQL, etc.) must be restricted to authorized users.'
  desc 'If PostgreSQL were to allow any user to make changes to database structure or logic, then those changes might be implemented without undergoing the appropriate testing and approvals that are part of a robust change management process.

Accordingly, only qualified and authorized individuals must be allowed to obtain access to information system components for purposes of initiating changes, including upgrades and modifications.

Unmanaged changes that occur to the database software libraries or configuration can lead to unauthorized or compromised installations.'
  desc 'check', 'Note: The following instructions use the PGDATA environment variable. Refer to APPENDIX-F for instructions on configuring PGDATA.

As the database administrator (shown here as "postgres"), list all users and their permissions by running the following SQL:

$ sudo su - postgres
$ psql -c "\\dp *.*"

Verify that all objects have the correct privileges. If they do not, this is a finding.

As the database administrator (shown here as "postgres"), verify the permissions of the database directory on the filesystem:

$ ls -la ${PGDATA?}

If permissions of the database directory are not limited to an authorized user account, this is a finding.'
  desc 'fix', 'As the database administrator, revoke any permissions from a role that are deemed unnecessary
	by running the following SQL:

ALTER ROLE bob NOCREATEDB;
ALTER ROLE bob NOCREATEROLE;
ALTER ROLE bob NOSUPERUSER;
ALTER ROLE bob NOINHERIT;
REVOKE SELECT ON some_function FROM bob;'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000133-DB-000362'
  tag gid: 'V-261885'
  tag rid: 'SV-261885r1000949_rule'
  tag stig_id: 'CD16-00-003000'
  tag fix_id: 'F-65647r1000659_fix'
  tag cci: ['CCI-001499']
  tag nist: ['CM-5 (6)']

  if input('windows_runner')
    describe 'This must be manually reviewed at this time' do
      skip 'This must be manually reviewed at this time'
    end
  else
    sql = postgres_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

    admins = input('pg_superusers').map { |name| "'#{name.gsub("'", "''")}'" }.join(',')
    objects_sql = <<~SQL
      SELECT n.nspname, c.relname, coalesce(r.rolname, 'PUBLIC'), a.privilege_type
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
      LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
      WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
        AND (a.is_grantable OR NOT (
          (a.grantee <> 0 AND r.rolname = ANY (ARRAY[#{admins}]::name[]))
          OR (a.grantee = 0 AND a.privilege_type = 'SELECT')
          OR (a.grantee = 0 AND a.privilege_type = 'UPDATE'
              AND n.nspname = 'pg_catalog' AND c.relname = 'pg_settings')
        ));
    SQL
    columns_sql = <<~SQL
      SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_attribute
        WHERE attnum > 0 AND NOT attisdropped AND cardinality(attacl) > 0
      );
    SQL

    databases_sql = 'SELECT datname FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn;'
    connected = begin
      databases_query = sql.query(databases_sql, [input('pg_db')])
      databases_query.exit_status == 0
    rescue Inspec::Exceptions::ResourceFailed
      false
    end
    only_if('Could not query PostgreSQL. Check the connection inputs and database access.') { connected }
    next unless connected

    databases_query.lines.each do |database|
      # postgres_session uses the database name in a connection URI.
      db = CGI.escape(database).gsub('+', '%20')
      describe sql.query(objects_sql, [db]) do
        its('exit_status') { should eq 0 }
        its('output') { should eq '' }
      end

      columns = sql.query(columns_sql, [db])
      describe columns do
        its('exit_status') { should eq 0 }
        its('output') { should be_in %w[t f] }
      end
      next unless columns.exit_status == 0 && columns.output == 't'

      describe "Column privileges in #{database}" do
        skip 'Compare the explicit column grants with the documented permissions for each role.'
      end
    end

    describe directory(input('pg_data_dir')) do
      it { should be_directory }
      it { should be_owned_by input('pg_owner') }
      its('mode') { should cmp '0700' }
    end
  end
end
