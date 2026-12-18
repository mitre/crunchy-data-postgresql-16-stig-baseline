control 'SV-261930' do
  title 'PostgreSQL must implement cryptographic mechanisms to prevent unauthorized modification of
	organization-defined information at rest (to include, at a minimum, PII and classified information) on
	organization-defined information system components.'
  desc 'PostgreSQLs handling data requiring "data-at-rest" protections must employ cryptographic mechanisms to prevent unauthorized disclosure and modification of the information at rest. These cryptographic mechanisms may be native to PostgreSQL or implemented via additional software or operating system/file system settings, as appropriate to the situation.

Selection of a cryptographic mechanism is based on the need to protect the integrity of organizational information. The strength of the mechanism is commensurate with the security category and/or classification of the information. Organizations have the flexibility to either encrypt all information on storage devices (i.e., full disk encryption) or encrypt specific data structures (e.g., files, records, or fields).

The decision of whether and what to encrypt rests with the data owner and is also influenced by the physical measures taken to secure the equipment and media on which the information resides.'
  desc 'check', %q(Review the system documentation to determine whether the organization has defined the information at rest that is to be protected from modification, which must include, at a minimum, PII and classified information.

If no information is identified as requiring such protection, this is not a finding.

Review the configuration of PostgreSQL, operating system/file system, and additional software as relevant.

If any of the information defined as requiring cryptographic protection from modification is not encrypted in a manner that provides the required level of protection, this is a finding.

One possible way to encrypt data within PostgreSQL is to use pgcrypto extension.

To check if pgcrypto is installed on PostgreSQL, as a database administrator (shown here as "postgres"), run the following command:

$ sudo su - postgres
$ psql -c "SELECT * FROM pg_available_extensions where name='pgcrypto'"

If data in the database requires encryption and pgcrypto is not available, this is a finding.

If disk or filesystem requires encryption, ask the system owner, database administrator (DBA), and system administrator (SA) to demonstrate filesystem or disk level encryption.

If this is required and is not found, this is a finding.)
  desc 'fix', "Configure PostgreSQL, operating system/file system, and additional software as relevant, to provide the required level of cryptographic protection.

The pgcrypto module provides cryptographic functions for PostgreSQL. Refer to supplementary content APPENDIX-E for documentation on installing pgcrypto.

With pgcrypto installed, it is possible to insert encrypted data into the database:

INSERT INTO accounts(username, password) VALUES ('bob', crypt('mypass', gen_salt('bf', 4));"
  impact 0.7
  tag severity: 'high'
  tag gtitle: 'SRG-APP-000428-DB-000386'
  tag gid: 'V-261930'
  tag rid: 'SV-261930r1211024_rule'
  tag stig_id: 'CD16-00-008500'
  tag fix_id: 'F-65692r1000794_fix'
  tag cci: ['CCI-002475']
  tag nist: ['SC-28 (1)']

  sql = postgres_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  pgcrypto_sql = "SELECT * FROM pg_available_extensions where name='pgcrypto'"

  connected = begin
    sql_output = sql.query(pgcrypto_sql, [input('pg_db')])
    sql_output.exit_status == 0
  rescue Inspec::Exceptions::ResourceFailed
    false
  end
  only_if('Could not query PostgreSQL. Check the connection inputs and database access.') { connected }
  next unless connected

  describe sql_output do
    its('output') { should match(/^pgcrypto\|/) }
  end
end
