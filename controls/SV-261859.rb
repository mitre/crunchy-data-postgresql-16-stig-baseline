require 'cgi'

control 'SV-261859' do
  title 'PostgreSQL must enforce approved authorizations for logical access to information and system resources
	in accordance with applicable access control policies.'
  desc "Authentication with a #{input('org_name')[:acronym]}-approved PKI certificate does not necessarily imply authorization to access PostgreSQL. To mitigate the risk of unauthorized access to sensitive information by entities that have been issued certificates by #{input('org_name')[:acronym]}-approved PKIs, all #{input('org_name')[:acronym]} systems, including databases, must be properly configured to implement access control policies.

Successful authentication must not automatically give an entity access to an asset or security boundary. Authorization procedures and controls must be implemented to ensure each authenticated entity also has a validated and current authorization. Authorization is the process of determining whether an entity, once authenticated, is permitted to access a specific asset. Information systems use access control policies and enforcement mechanisms to implement this requirement.

Access control policies include identity-based policies, role-based policies, and attribute-based policies. Access enforcement mechanisms include access control lists, access control matrices, and cryptography. These policies and mechanisms must be employed by the application to control access between users (or processes acting on behalf of users) and objects (e.g., devices, files, records, processes, programs, and domains) in the information system.

This requirement is applicable to access control enforcement applications, a category that includes database management systems. If PostgreSQL does not follow applicable policy when approving access, it may be in conflict with networks or other applications in the information system. This may result in users either gaining or being denied access inappropriately and in conflict with applicable policy."
  desc 'check', %q(Note: The following instructions use the PGDATA environment variable. Refer to APPENDIX-F for instructions on configuring PGDATA.

From the system security plan or equivalent documentation, determine the appropriate permissions on database objects for each kind (group role) of user. If this documentation is missing, this is a finding.

As the database administrator (shown here as "postgres"), check the privileges of all roles in the database by running the following SQL:

$ sudo su - postgres
$ psql -c '\du'

Review all roles and their associated privileges. If any roles' privileges exceed those documented, this is a finding.

As the database administrator (shown here as "postgres"), check the configured privileges for tables and columns by running the following SQL:

$ sudo su - postgres
$ psql -c '\dp'

Review all access privileges and column access privileges list. If any roles' privileges exceed those documented, this is a finding.

As the database administrator (shown here as "postgres"), check the configured authentication settings in pg_hba.conf:

$ sudo su - postgres
$ cat ${PGDATA?}/pg_hba.conf

Review all entries and their associated authentication methods. If any entries do not have their documented authentication requirements, this is a finding.)
  desc 'fix', %q(Note: The following instructions use the PGDATA environment variable. Refer to APPENDIX-F for instructions on configuring PGDATA.

Create and/or maintain documentation of each group role's appropriate permissions on database objects.

Implement these permissions in the database and remove any permissions that exceed those documented.

The following are examples of how to use role privileges in PostgreSQL to enforce access controls. For a complete list of privileges, refer to the official documentation: https://www.postgresql.org/docs/current/static/sql-createrole.html.

#### Roles Example 1

The following example demonstrates how to create an admin role with CREATEDB and CREATEROLE privileges.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "CREATE ROLE admin WITH CREATEDB CREATEROLE"

#### Roles Example 2

The following example demonstrates how to create a role with a password that expires and makes the role a member of the "admin" group.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "CREATE ROLE joe LOGIN ENCRYPTED PASSWORD 'stig_2024' VALID UNTIL '2024-09-20' IN ROLE admin"

#### Roles Example 3

The following demonstrates how to revoke privileges from a role using REVOKE.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "REVOKE admin FROM joe"

#### Roles Example 4

The following demonstrates how to alter privileges in a role using ALTER.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "ALTER ROLE joe NOLOGIN"

The following are examples of how to use grant privileges in PostgreSQL to enforce access controls on objects. For a complete list of privileges, refer to the official documentation: https://www.postgresql.org/docs/current/static/sql-grant.html.

#### Grant Example 1

The following example demonstrates how to grant INSERT on a table to a role.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "GRANT SELECT ON stig_test TO joe"

#### Grant Example 2

The following example demonstrates how to grant ALL PRIVILEGES on a table to a role.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "GRANT ALL PRIVILEGES ON stig_test TO joe"

#### Grant Example 3

The following example demonstrates how to grant a role to a role.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "GRANT admin TO joe"

#### Revoke Example 1

The following example demonstrates how to revoke access from a role.

As the database administrator (shown here as "postgres"), run the following SQL:

$ sudo su - postgres

$ psql -c "REVOKE admin FROM joe"

To change authentication requirements for the database, as the database administrator (shown here as "postgres"), edit pg_hba.conf:

$ sudo su - postgres

$ vi ${PGDATA?}/pg_hba.conf

Edit authentication requirements to the organizational requirements. Refer to the official documentation for the complete list of options for authentication: http://www.postgresql.org/docs/current/static/auth-pg-hba-conf.html.

After changes to pg_hba.conf, reload the server:

$ sudo systemctl reload postgresql-${PGVER?})
  impact 0.7
  tag severity: 'high'
  tag gtitle: 'SRG-APP-000033-DB-000084'
  tag gid: 'V-261859'
  tag rid: 'SV-261859r1137654_rule'
  tag stig_id: 'CD16-00-000300'
  tag fix_id: 'F-65621r1000581_fix'
  tag cci: ['CCI-000213']
  tag nist: ['AC-3']

  if input('windows_runner')
    describe 'Requires manual review at this time.' do
      skip 'Requires manual review at this time.'
    end
  else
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

    admins = input('pg_superusers').map { |name| "'#{name.gsub("'", "''")}'" }.join(',')
    objects_sql = <<~SQL
      SELECT n.nspname, c.relname, coalesce(r.rolname, 'PUBLIC'), a.privilege_type
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
      LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
      WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
        AND n.nspname !~ '^pg_' AND pg_catalog.pg_table_is_visible(c.oid)
        AND (a.is_grantable OR NOT (
          (a.grantee <> 0 AND r.rolname = ANY (ARRAY[#{admins}]::name[]))
          OR (a.grantee = 0 AND a.privilege_type = 'SELECT')
        ));
    SQL
    columns_sql = <<~SQL
      SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_attribute
        WHERE attnum > 0 AND NOT attisdropped AND cardinality(attacl) > 0
      );
    SQL

    databases_sql = 'SELECT datname FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn;'
    databases_query = sql.query(databases_sql, [input('pg_db')])
    describe databases_query do
      its('exit_status') { should eq 0 }
    end
    next unless databases_query.exit_status == 0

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

    hba = postgres_hba_conf(input('pg_hba_conf_file'))
    describe hba do
      its('type') { should_not be_empty }
    end

    # Reject rules deny access, so they do not need an approved authentication method.
    access = hba.where { auth_method != 'reject' }
    describe access.where { type == 'local' } do
      its('user.uniq') { should be_in input('pg_superusers') }
      its('auth_method') { should_not include 'trust' }
    end

    replicas = input('pg_replicas').reject(&:empty?)
    replication = access.where { database == 'replication' }
    unless replicas.empty? && replication.entries.empty?
      describe replication do
        its('type') { should all(match(/\Ahost/)) }
        its('address.uniq.sort') { should eq replicas.sort }
        its('user.uniq') { should eq ['replication'] }
      end
    end

    approved = input('approved_auth_methods')
    unapproved = access.where do
      (type.start_with?('host') || database == 'replication') &&
        !approved.include?(auth_method) && !approved.include?("#{auth_method} #{auth_params}")
    end
    describe unapproved do
      its('auth_method') { should be_empty }
    end
  end
end
