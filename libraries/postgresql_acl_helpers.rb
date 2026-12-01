# SQL fragments shared by ownership and privilege checks.
module PostgresqlAclHelpers
  def pg_sql_literal(value)
    escaped = value.to_s.gsub('\\') { '\\\\' }.gsub("'", "''")
    "E'#{escaped}'"
  end

  def pg_sql_list(values)
    values = Array(values)
    return 'SELECT NULL::text WHERE FALSE' if values.empty?

    values.map { |value| pg_sql_literal(value) }.join(', ')
  end

  def pg_authorized_object_owners
    ([input('pg_owner')] + input('pg_superusers') + input('pg_object_owners')).uniq
  end

  # PostgreSQL's pg_database_owner represents the owner of the current database;
  # resolve that delegation before comparing it with documented authorized roles.
  def pg_effective_owner_sql(owner_oid)
    "CASE WHEN pg_catalog.pg_get_userbyid(#{owner_oid}) = 'pg_database_owner' " \
      'THEN (SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_catalog.pg_database ' \
      "WHERE datname = current_database()) ELSE pg_catalog.pg_get_userbyid(#{owner_oid}) END"
  end

  def pg_acl_privileges(codes)
    names = { 'a' => 'INSERT', 'r' => 'SELECT', 'w' => 'UPDATE', 'd' => 'DELETE',
              'D' => 'TRUNCATE', 'x' => 'REFERENCES', 't' => 'TRIGGER', 'U' => 'USAGE' }
    codes.chars.map { |code| names.fetch(code) }.uniq
  end

  def pg_unauthorized_owners_sql
    owners = pg_sql_list(pg_authorized_object_owners)
    schema_owner = pg_effective_owner_sql('n.nspowner')
    object_owner = pg_effective_owner_sql('c.relowner')
    function_owner = pg_effective_owner_sql('p.proowner')
    <<~SQL
      SELECT 'schema', n.nspname, n.nspname, #{schema_owner}
      FROM pg_catalog.pg_namespace n
      WHERE #{schema_owner} NOT IN (#{owners})
      UNION ALL
      SELECT 'relation', n.nspname, c.relname, #{object_owner}
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relkind IN ('r', 'p', 'i', 'I', 'S', 'v', 'm', 'f')
        AND #{object_owner} NOT IN (#{owners})
      UNION ALL
      SELECT 'function', n.nspname, p.proname, #{function_owner}
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE #{function_owner} NOT IN (#{owners});
    SQL
  end
end

class ::Inspec::ProfileContext
  include PostgresqlAclHelpers
end

# Control blocks execute on Rule instances, not only the profile loader.
class ::Inspec::Rule
  include PostgresqlAclHelpers
end
