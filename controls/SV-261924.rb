require 'cgi'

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

  sql = postgres_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  roles_sql = 'SELECT r.rolname FROM pg_catalog.pg_roles r;'
  connected = begin
    roles_query = sql.query(roles_sql, [input('pg_db')])
    roles_query.exit_status == 0
  rescue Inspec::Exceptions::ResourceFailed
    false
  end
  only_if('Could not query PostgreSQL. Check the connection inputs and database access.') { connected }
  next unless connected

  roles = roles_query.lines

  roles.each do |role|
    next if input('pg_superusers').include?(role)

    superuser_sql = 'SELECT r.rolsuper FROM pg_catalog.pg_roles r ' \
                    "WHERE r.rolname = '#{role.gsub("'", "''")}';"

    describe sql.query(superuser_sql, [input('pg_db')]) do
      its('exit_status') { should eq 0 }
      its('output') { should_not eq 't' }
    end
  end

  authorized = [input('pg_owner'), *input('pg_superusers')]
  owners = authorized.map { |name| Regexp.escape(name) }.join('|')

  database_granted_privileges = 'CTc'
  database_public_privileges = 'Tc'
  database_acl = "^((((#{owners})=[#{database_granted_privileges}]+|" \
                 "=[#{database_public_privileges}]+)/\\w+,?)+|)\\|"
  database_acl_regex = Regexp.new(database_acl)

  databases_sql = 'SELECT pg_catalog.pg_get_userbyid(datdba), datname FROM pg_catalog.pg_database ' \
                  'WHERE NOT datistemplate AND datallowconn;'
  databases_query = sql.query(databases_sql, [input('pg_db')])
  describe databases_query do
    its('exit_status') { should eq 0 }
  end
  next unless databases_query.exit_status == 0

  schemas_sql = "SELECT pg_catalog.array_to_string(n.nspacl, E','), n.nspname " \
                'FROM pg_catalog.pg_namespace n ' \
                "WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema';"

  databases_query.lines.each do |row|
    database_owner, database = row.split('|', 2)
    datacl_sql = "SELECT pg_catalog.array_to_string(datacl, E','), datname " \
                 "FROM pg_catalog.pg_database WHERE datname = '#{database.gsub("'", "''")}';"

    describe sql.query(datacl_sql, [input('pg_db')]) do
      its('exit_status') { should eq 0 }
      its('output') { should match database_acl_regex }
    end

    # Only allow pg_database_owner when its effective owner is authorized.
    schema_owners = authorized.include?(database_owner) ? "#{owners}|pg_database_owner" : owners
    schema_acl_regex = %r{^(?:(?:(?:#{schema_owners})=[UC]+|=U)/\w+,?)*\|}

    db = CGI.escape(database).gsub('+', '%20')
    describe sql.query(schemas_sql, [db]) do
      its('exit_status') { should eq 0 }
      its('lines') { should all(match(schema_acl_regex)) }
    end
  end
end
