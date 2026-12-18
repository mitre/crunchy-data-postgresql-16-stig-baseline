control 'SV-261894' do
  title 'PostgreSQL must enforce authorized access to all PKI private keys stored/used by PostgreSQL.'
  desc "The #{input('org_name')[:acronym]} standard for authentication is #{input('org_name')[:acronym]}-approved PKI certificates. PKI certificate-based authentication is performed by requiring the certificate holder to cryptographically prove possession of the corresponding private key.

If the private key is stolen, an attacker can use the private key(s) to impersonate the certificate holder. In cases where the DBMS-stored private keys are used to authenticate PostgreSQL to the system's clients, loss of the corresponding private keys would allow an attacker to successfully perform undetected man in the middle attacks against the PostgreSQL system and its clients.

Both the holder of a digital certificate and the issuing authority must take careful measures to protect the corresponding private key. Private keys should always be generated and protected in FIPS 140-2 or 140-3 validated cryptographic modules.

All access to the private key(s) of PostgreSQL must be restricted to authorized and authenticated users. If unauthorized users have access to one or more of PostgreSQL's private keys, an attacker could gain access to the key(s) and use them to impersonate the database on the network or otherwise perform unauthorized actions."
  desc 'check', %q(As the database administrator (shown here as "postgres"), verify the following settings:

$ sudo su - postgres
$ psql -c "select name,                                                         case when setting = '' then                                                                            '<undefined>'                                                                                      when substring(setting, 1, 1) = '/' then                                                               setting                                                                                            else (select setting from pg_settings where name = 'data_directory') || '/' || setting               end as setting                                                                                     from pg_settings                                                                                     where name in ('ssl_ca_file', 'ssl_cert_file', 'ssl_crl_file', 'ssl_key_file');"

If the directory in which these files are stored is not protected, this is a finding.)
  desc 'fix', 'Note: The following instructions use the PGDATA and PGVER environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-H for PGVER.

Store all PostgreSQL PKI private keys in a FIPS 140-2-validated cryptographic module.

Ensure access to PostgreSQL PKI private keys is restricted to only authenticated and authorized users.

PostgreSQL private key(s) can be stored in $PGDATA directory, which is only accessible by the database owner (usually postgres, DBA) user. Do not allow access to this system account to unauthorized users.

To put the keys in a different directory, as the database administrator (shown here as "postgres"), set the following settings to a protected directory:

$ sudo su - postgres
$ vi ${PGDATA?}/postgresql.conf
ssl_ca_file = "/some/protected/directory/root.crt"
ssl_crl_file = "/some/protected/directory/root.crl"
ssl_cert_file = "/some/protected/directory/server.crt"
ssl_key_file = "/some/protected/directory/server.key"

As the system administrator, restart the server with the new configuration:

# SYSTEMD SERVER ONLY
$ sudo systemctl restart postgresql-${PGVER?}

For more information on configuring PostgreSQL to use SSL, refer to supplementary content APPENDIX-G.'
  impact 0.7
  tag severity: 'high'
  tag gtitle: 'SRG-APP-000176-DB-000068'
  tag gid: 'V-261894'
  tag rid: 'SV-261894r1000687_rule'
  tag stig_id: 'CD16-00-004100'
  tag fix_id: 'F-65656r1000686_fix'
  tag cci: ['CCI-000186']
  tag nist: ['IA-5 (2) (b)', 'IA-5 (2) (a) (1)']

  pg_owner = input('pg_owner')

  sql = postgres_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  files_sql = <<~SQL
    SELECT setting FROM pg_catalog.pg_settings
    WHERE name IN ('ssl_ca_file', 'ssl_cert_file', 'ssl_crl_file', 'ssl_key_file')
      AND setting <> '';
  SQL
  connected = begin
    files = sql.query(files_sql, [input('pg_db')])
    files.exit_status == 0
  rescue Inspec::Exceptions::ResourceFailed
    false
  end
  only_if('Could not query PostgreSQL. Check the connection inputs and database access.') { connected }
  next unless connected

  # PostgreSQL reports default server.crt and server.key paths even when SSL is off.
  directories = files.lines.filter_map do |setting|
    path = File.absolute_path(setting, input('pg_data_dir'))
    File.dirname(path) if file(path).file?
  end
  only_if('No configured PKI files were found. Review private key storage manually.') { !directories.empty? }

  directories.uniq.each do |path|
    describe directory(path) do
      its('owner') { should be_in ['root', pg_owner] }
      its('mode') { should cmp '0700' }
    end
  end
end
