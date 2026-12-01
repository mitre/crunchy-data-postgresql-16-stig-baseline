control 'SV-261902' do
  title 'PostgreSQL must isolate security functions from nonsecurity functions.'
  desc 'An isolation boundary provides access control and protects the integrity of the hardware, software, and firmware that perform security functions.

Security functions are the hardware, software, and/or firmware of the information system responsible for enforcing the system security policy and supporting the isolation of code and data on which the protection is based.

Developers and implementers can increase the assurance in security functions by employing well-defined security policy models; structured, disciplined, and rigorous hardware and software development techniques; and sound system/security engineering principles.

Database Management Systems typically separate security functionality from nonsecurity functionality via separate databases or schemas. Database objects or code implementing security functionality should not be commingled with objects or code implementing application logic. When security and nonsecurity functionality are commingled, users who have access to nonsecurity functionality may be able to access security functionality.'
  desc 'check', 'Check PostgreSQL settings to determine whether objects or code implementing security functionality are located in a separate security domain, such as a separate database or schema created specifically for security functionality.

By default, all objects in pg_catalog and information_schema are owned by the database administrator.

To check the access controls for those schemas, as the database administrator (shown here as "postgres"), run the following commands to review the access privileges granted on the data dictionary and security tables, views, sequences, functions and trigger procedures:

$ sudo su - postgres
$ psql -x -c "\\dp pg_catalog.*"
$ psql -x -c "\\dp information_schema.*"

Repeat the \\dp statements for any additional schemas that contain locally defined security objects.

Repeat using \\df+*.* to review ownership of PostgreSQL functions:

$ sudo su - postgres
$ psql -x -c "\\df+ pg_catalog.*"
$ psql -x -c "\\df+ information_schema.*"

Refer to the PostgreSQL online documentation for GRANT for help in interpreting the Access Privileges column in the output from \\du. Note that an entry starting with an equals sign indicates privileges granted to Public (all users). By default, most of the tables and views in the pg_catalog and information_schema schemas can be read by Public.

If any user besides the database administrator(s) is listed in access privileges and not documented, this is a finding.

If security-related database objects or code are not kept separate, this is a finding.'
  desc 'fix', 'Do not locate security-related database objects with application tables or schema.

Review any site-specific applications security modules built into the database: determine what schema they are
located in and take appropriate action.

Do not grant access to pg_catalog or information_schema to anyone but the database administrator(s). Access to the
database administrator account(s) must not be granted to anyone without official approval.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000233-DB-000124'
  tag gid: 'V-261902'
  tag rid: 'SV-261902r1000711_rule'
  tag stig_id: 'CD16-00-005300'
  tag fix_id: 'F-65664r1000710_fix'
  tag cci: ['CCI-001084']
  tag nist: ['SC-3']

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))
  # Authorization to own application objects does not grant access to the
  # security catalogs. Keep this boundary limited to database administrators.
  owners = pg_sql_list(([input('pg_owner')] + input('pg_superusers')).uniq)
  public_privileges = pg_sql_list(pg_acl_privileges(input('pg_object_public_privileges')))
  owner_privileges = pg_sql_list(pg_acl_privileges(input('pg_object_granted_privileges')))
  exceptions = input('pg_object_exceptions')
  exception_clause = exceptions.empty? ? '' : "AND c.relname NOT IN (#{pg_sql_list(exceptions)})"
  grantee = pg_effective_owner_sql('acl.grantee')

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
      AND n.nspname IN ('pg_catalog', 'information_schema')
      #{exception_clause}
      AND NOT (
        (#{grantee} IN (#{owners}) AND acl.privilege_type IN (#{owner_privileges}))
        OR (acl.grantee = 0 AND acl.privilege_type IN (#{public_privileges}))
      );
  SQL
  describe sql.query(unauthorized_acl_sql, [input('pg_db')]) do
    its('exit_status') { should eq 0 }
    its('output') { should eq '' }
  end

  function_owner = pg_effective_owner_sql('p.proowner')
  functions_sql = <<~SQL
    SELECT n.nspname, p.proname, #{function_owner}
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname IN ('pg_catalog', 'information_schema')
      AND #{function_owner} NOT IN (#{owners});
  SQL
  describe sql.query(functions_sql, [input('pg_db')]) do
    its('exit_status') { should eq 0 }
    its('output') { should eq '' }
  end
end
