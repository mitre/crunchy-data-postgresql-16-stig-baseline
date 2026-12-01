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
    sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))
    authorized_owners = pg_sql_list(pg_authorized_object_owners)
    grantee = pg_effective_owner_sql('acl.grantee')

    # Inspect each database separately. An identically named object in another
    # database can have different privileges and must not be deduplicated.
    databases = sql.query('SELECT datname FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn;', [input('pg_db')])
    describe databases do
      its('exit_status') { should eq 0 }
      its('lines') { should_not be_empty }
    end

    if databases.exit_status.zero?
      databases.lines.each do |database|
        unauthorized_acl_sql = <<~SQL
          SELECT n.nspname, c.relname, c.relkind,
                 CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
                 acl.privilege_type
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 'S'::"char" ELSE 'r'::"char" END, c.relowner))
          ) acl
          WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
            AND NOT (
              #{grantee} IN (#{authorized_owners})
              OR (acl.grantee = 0 AND acl.privilege_type = 'SELECT')
              OR (n.nspname = 'pg_catalog' AND c.relname = 'pg_settings'
                  AND acl.grantee = 0 AND acl.privilege_type IN ('SELECT', 'UPDATE'))
            );
        SQL
        describe sql.query(unauthorized_acl_sql, [database]) do
          its('exit_status') { should eq 0 }
          its('output') { should eq '' }
        end
      end
    end

    describe 'Column acl check' do
      skip "Review all access privileges and column access privileges list.
		  If any roles' privileges exceed those documented, this is a finding."
    end

    describe directory(input('pg_data_dir')) do
      it { should be_directory }
      it { should be_owned_by input('pg_owner') }
      its('mode') { should cmp '0700' }
    end
  end
end
