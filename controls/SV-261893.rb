control 'SV-261893' do
  title 'PostgreSQL, when using PKI-based authentication, must validate certificates by performing RFC 5280-compliant certification path validation.'
  desc "The #{input('org_name')[:acronym]} standard for authentication is #{input('org_name')[:acronym]}-approved PKI certificates.

A certificate's certification path is the path from the end entity certificate to a trusted root certification authority (CA). Certification path validation is necessary for a relying party to make an informed decision regarding acceptance of an end entity certificate. Certification path validation includes checks such as certificate issuer trust, time validity and revocation status for each certificate in the certification path. Revocation status information for CA and subject certificates in a certification path is commonly provided via certificate revocation lists (CRLs) or online certificate status protocol (OCSP) responses.

Database Management Systems that do not validate certificates by performing RFC 5280-compliant certification path validation are in danger of accepting certificates that are invalid and/or counterfeit. This could allow unauthorized access to the database."
  desc 'check', %q(Note: The following instructions use the PGDATA environment variable. Refer to APPENDIX-F for instructions on configuring PGDATA.

To verify that a CRL file exists, as the database administrator (shown here as "postgres"), run the following:

$ sudo su - postgres
$ psql -c "SELECT CASE WHEN length(setting) > 0
THEN CASE WHEN substring(setting, 1, 1) = '/'
THEN setting
ELSE (SELECT setting FROM pg_settings WHERE name = 'data_directory') || '/' || setting
END
ELSE ''
END AS ssl_crl_file
FROM pg_settings
WHERE name = 'ssl_crl_file';"

If this is not set to a CRL file, this is a finding.

Verify the existence of the CRL file by checking the directory from above:

$ sudo su - postgres
$ ls -ld <ssl_crl_file>

If the CRL file does not exist, this is a finding.

Verify that hostssl entries in pg_hba.conf have "cert" and "clientcert=verify-ca" enabled:

$ sudo su - postgres
$ grep '^hostssl.*cert.*clientcert=verify-ca ' ${PGDATA?}/pg_hba.conf

If hostssl entries are not returned, this is a finding.

If certificates are not being validated by performing RFC 5280-compliant certification path validation, this is a finding.)
  desc 'fix', %q(Note: The following instructions use the PGDATA and PGVER environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-H for PGVER.

To configure PostgreSQL to use SSL, refer to supplementary content APPENDIX-G.

To generate a Certificate Revocation List, refer to the official Red Hat Documentation: https://access.redhat.com/documentation/en-US/Red_Hat_Update_Infrastructure/2.1/html/Administration_Guide/chap-Red_Hat_Update_Infrastructure-Administration_Guide-Certification_Revocation_List_CRL.html.

As the database administrator (shown here as "postgres"), copy the CRL file into the data directory:

As the system administrator, copy the CRL file into the PostgreSQL Data Directory:

$ sudo cp root.crl ${PGDATA?}/root.crl

As the database administrator (shown here as "postgres"), set the ssl_crl_file parameter to the filename of the CRL:

$ sudo su - postgres
$ vi ${PGDATA?}/postgresql.conf
ssl_crl_file = 'root.crl'

In pg_hba.conf, require ssl authentication:

$ sudo su - postgres
$ vi ${PGDATA?}/pg_hba.conf
hostssl <database> <user> <address> cert clientcert=verify-ca

As the system administrator, reload the server with the new configuration:

# SYSTEMD SERVER ONLY
$ sudo systemctl reload postgresql-${PGVER?})
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000175-DB-000067'
  tag gid: 'V-261893'
  tag rid: 'SV-261893r1000684_rule'
  tag stig_id: 'CD16-00-004000'
  tag fix_id: 'F-65655r1000683_fix'
  tag cci: ['CCI-000185']
  tag nist: ['IA-5 (2) (a)', 'IA-5 (2) (b) (1)']

  sql = postgres_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  connected = begin
    ssl_crl_file_query = sql.query('SHOW ssl_crl_file;', [input('pg_db')])
    ssl_crl_file_query.exit_status == 0
  rescue Inspec::Exceptions::ResourceFailed
    false
  end
  only_if('Could not query PostgreSQL. Check the connection inputs and database access.') { connected }
  next unless connected

  describe ssl_crl_file_query do
    its('output') { should_not eq '' }
  end

  ssl_crl_file = ssl_crl_file_query.output

  # PostgreSQL permits either an absolute filename or a path relative to PGDATA.
  # An unset CRL remains a finding; do not substitute a file it is not using.
  unless ssl_crl_file.empty?
    ssl_crl_path = File.expand_path(ssl_crl_file, input('pg_data_dir'))
    describe file(ssl_crl_path) do
      it { should be_file }
    end
  end

  # PostgreSQL 16 reports cert authentication as clientcert=verify-full.
  hostssl_sql = <<~SQL
    SELECT EXISTS (
      SELECT 1 FROM pg_catalog.pg_hba_file_rules
      WHERE type = 'hostssl' AND error IS NULL
        AND options && ARRAY['clientcert=verify-ca', 'clientcert=verify-full']
    );
  SQL
  describe sql.query(hostssl_sql, [input('pg_db')]) do
    its('exit_status') { should eq 0 }
    its('output') { should eq 't' }
  end
end
