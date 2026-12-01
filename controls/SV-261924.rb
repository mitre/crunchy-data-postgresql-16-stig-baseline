control 'SV-261924' do
  title 'PostgreSQL must enforce access restrictions associated with changes to the configuration of the DBMS or database(s).'
  desc 'Failure to provide logical access restrictions associated with changes to configuration may have
	significant effects on the overall security of the system.

When dealing with access restrictions pertaining to change control, it should be noted that any changes to the
hardware, software, and/or firmware components of the information system can potentially have significant effects
on the overall security of the system.

Accordingly, only qualified and authorized individuals should be allowed to obtain access to system components for
the purposes of initiating changes, including upgrades and modifications.'
  desc 'check', 'To list all the permissions of individual roles, as the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres
$ psql -c "\\du"

If any role has SUPERUSER that should not, this is a finding.

List all the permissions of databases and schemas by running the following SQL:

$ sudo su - postgres
$ psql -c "\\l"
$ psql -c "\\dn+"

If any database or schema has update ("W") or create ("C") privileges and should not, this is a finding.'
  desc 'fix', 'Configure PostgreSQL to enforce access restrictions associated with changes to the configuration
	of PostgreSQL or database(s).

Use ALTER ROLE to remove accesses from roles:

$ psql -c "ALTER ROLE <role_name> NOSUPERUSER"

Use REVOKE to remove privileges from databases and schemas:

$ psql -c "REVOKE ALL PRIVILEGES ON <table> FROM <role_name>"'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000380-DB-000360'
  tag gid: 'V-261924'
  tag rid: 'SV-261924r1000777_rule'
  tag stig_id: 'CD16-00-007800'
  tag fix_id: 'F-65686r1000776_fix'
  tag cci: ['CCI-001813']
  tag nist: ['CM-5 (1)', 'CM-5 (1) (a)']

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))
  authorized_superusers = pg_sql_list(input('pg_superusers'))
  unauthorized_superusers = "SELECT rolname FROM pg_catalog.pg_roles WHERE rolsuper AND rolname NOT IN (#{authorized_superusers});"
  describe sql.query(unauthorized_superusers, [input('pg_db')]) do
    its('exit_status') { should eq 0 }
    its('output') { should eq '' }
  end

  owners = pg_sql_list(pg_authorized_object_owners)
  database_acl_sql = <<~SQL
    SELECT d.datname, CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
           a.privilege_type
    FROM pg_catalog.pg_database d
    CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) a
    WHERE NOT d.datistemplate
      AND NOT (
        pg_catalog.pg_get_userbyid(a.grantee) IN (#{owners})
        OR (a.grantee = 0 AND a.privilege_type IN ('CONNECT', 'TEMPORARY'))
      );
  SQL
  describe sql.query(database_acl_sql, [input('pg_db')]) do
    its('exit_status') { should eq 0 }
    its('output') { should eq '' }
  end

  databases = sql.query('SELECT datname FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn;', [input('pg_db')])
  describe databases do
    its('exit_status') { should eq 0 }
    its('lines') { should_not be_empty }
  end

  if databases.exit_status.zero?
    databases.lines.each do |database|
      grantee = pg_effective_owner_sql('a.grantee')
      # Query schemas and privileges together, in the database being inspected.
      # A failed query must never become a list of supposed schema names.
      schema_acl_sql = <<~SQL
        SELECT n.nspname, CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
               a.privilege_type
        FROM pg_catalog.pg_namespace n
        CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
        WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
          AND NOT (
            #{grantee} IN (#{owners})
            OR (a.grantee = 0 AND a.privilege_type = 'USAGE')
          );
      SQL
      describe sql.query(schema_acl_sql, [database]) do
        its('exit_status') { should eq 0 }
        its('output') { should eq '' }
      end
    end
  end
end
