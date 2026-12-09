control 'SV-261957' do
  title 'PostgreSQL must generate audit records when unsuccessful logons or connection attempts occur.'
  desc 'For completeness of forensic analysis, it is necessary to track failed attempts to log on to
	PostgreSQL. While positive identification may not be possible in a case of failed authentication, as much
		information as possible about the incident must be captured.'
  desc 'check', 'Note: The following instructions use the PGDATA and PGLOG environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-I on PGLOG.

In this example the user "joe" will log in to the Postgres database unsuccessfully:

$ psql -d postgres -U joe

As the database administrator (shown here as "postgres"), check ${PGLOG?} for a FATAL connection audit trail:

$ sudo su - postgres
$ cat ${PGDATA?}/${PGLOG?}/{latest_log>
< 2024-02-16 16:18:13.027 UTC joe 56c65135.b5f postgres: >LOG: connection authorized: user=joe database=postgres
< 2024-02-16 16:18:13.027 UTC joe 56c65135.b5f postgres: >FATAL: role "joe" does not exist

If an audit record is not generated each time a user (or other principal) attempts, but fails to log on or connect to PostgreSQL (including attempts where the user ID is invalid/unknown), this is a finding.'
  desc 'fix', %q(Note: The following instructions use the PGDATA and PGVER environment variables. Refer to APPENDIX-F for instructions on configuring PGDATA and APPENDIX-H for PGVER.

To ensure logging is enabled, see the instructions in the supplementary content APPENDIX-C.

If logging is enabled the following configurations must be made to log unsuccessful connections, date/time, username, and session identifier.

As the database administrator (shown here as "postgres"), edit postgresql.conf:

$ sudo su - postgres
$ vi ${PGDATA?}/postgresql.conf

Edit the following parameters:

log_connections = on
log_line_prefix = '< %m %u %c: >'

Where:
* %m is the time and date
* %u is the username
* %c is the session ID for the connection

As the system administrator, reload the server with the new configuration:

$ sudo systemctl reload postgresql-${PGVER?})
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000503-DB-000351'
  tag gid: 'V-261957'
  tag rid: 'SV-261957r1000876_rule'
  tag stig_id: 'CD16-00-011300'
  tag fix_id: 'F-65719r1000875_fix'
  tag cci: ['CCI-000172']
  tag nist: ['AU-12 c']

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))

  if directory(input('pg_audit_log_dir')).exist?
    marker = postgres_audit_identifier('SV-261957')
    # A nonexistent, unique login role exercises authentication itself. A
    # deliberately invalid probe password is test data, never the DBA secret.
    login = "PGCONNECT_TIMEOUT=5 PGAPPNAME=#{Shellwords.escape(marker)} PGPASSWORD=invalid-audit-probe " \
            "psql --no-psqlrc --no-password --host=#{Shellwords.escape(input('pg_host').to_s)} " \
            "--port=#{Shellwords.escape(input('pg_port').to_s)} --username=#{Shellwords.escape(marker)} " \
            "--dbname=#{Shellwords.escape(input('pg_db'))} --command='SELECT 1;'"
    denial = /FATAL:\s+(?:role "#{marker}" does not exist|password authentication failed for user "#{marker}"|no pg_hba.conf entry for host)/
    result = postgres_audit_probe('SV-261957', sql, marker,
                                  setup: [], probes: [], cleanup: [],
                                  command_probe: { command: login, expected: denial },
                                  audit_patterns: [/FATAL[^\r\n]*#{marker}/])
    describe result do
      its('setup_errors') { should be_empty }
      its('probe_errors') { should be_empty }
      its('cleanup_errors') { should be_empty }
      its('audit_errors') { should be_empty }
    end
  else
    describe 'PostgreSQL audit log directory' do
      skip "Audit log evidence is unavailable at #{input('pg_audit_log_dir')}. Verify the configured log destination and review this control manually."
    end
  end
end
