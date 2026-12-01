require 'shellwords'

control 'SV-261936' do
  title 'Security-relevant software updates to PostgreSQL must be installed within the time period directed by an
	authoritative source (e.g., IAVM, CTOs, DTMs, and STIGs).'
  desc 'Security flaws with software applications, including database management systems, are discovered daily. Vendors are constantly updating and patching their products to address newly discovered security vulnerabilities. Organizations (including any contractor to the organization) are required to promptly install security-relevant software updates (e.g., patches, service packs, and hot fixes). Flaws discovered during security assessments, continuous monitoring, incident response activities, or information system error handling must also be addressed expeditiously.

Organization-defined time periods for updating security-relevant software may vary based on a variety of factors including, for example, the security category of the information system or the criticality of the update (i.e., severity of the vulnerability related to the discovered flaw).

This requirement will apply to software patch management solutions that are used to install patches across the enclave and also to applications themselves that are not part of that patch management solution. For example, many browsers today provide the capability to install their own patch software. Patch criticality, as well as system criticality, will vary. Therefore, the tactical situations regarding the patch management process will also vary. This means that the time period used must be a configurable parameter. Time frames for application of security-relevant software updates may be dependent upon the Information Assurance Vulnerability Management (IAVM) process.

The application will be configured to check for and install security-relevant software updates within an identified time period from the availability of the update. The specific time period will be defined by an authoritative source (e.g., IAVM, CTOs, DTMs, and STIGs).'
  desc 'check', 'If new packages are available for PostgreSQL, they can be reviewed in the package manager appropriate for the server operating system:

To list the version of installed PostgreSQL using psql:

$ sudo su - postgres
$ psql --version

To list the current version of software for RPM:

$ rpm -qa | grep postgres

To list the current version of software for APT:

$ apt-cache policy postgres

All versions of PostgreSQL are listed here: http://www.postgresql.org/support/versioning/.

All security-relevant software updates for PostgreSQL are listed here: http://www.postgresql.org/support/security/.

If PostgreSQL is not at the latest version, this is a finding.

If PostgreSQL is not at the latest version and the evaluated version has CVEs (IAVAs), then this is a CAT I finding.'
  desc 'fix', 'Institute and adhere to policies and procedures to ensure that patches are consistently applied to
	PostgreSQL within the time allowed.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000456-DB-000390'
  tag gid: 'V-261936'
  tag rid: 'SV-261936r1137667_rule'
  tag stig_id: 'CD16-00-009200'
  tag fix_id: 'F-65698r1000812_fix'
  tag cci: ['CCI-002605']
  tag nist: ['SI-2 c']

  pg_version = input('pg_version').to_s
  expected_version = pg_version[/\A\d+\.\d+(?:\.\d+)?(?=\s|\z)/]

  describe 'The expected PostgreSQL server version' do
    subject { expected_version }
    it { should_not be_nil }
  end

  sql = postgresql_session(input('pg_dba'), input('pg_dba_password'), input('pg_host'), input('pg_port'))
  running_version = sql.query('SHOW server_version;', [input('pg_db')])
  describe running_version do
    its('exit_status') { should eq 0 }
  end

  if expected_version
    describe running_version do
      # Ignore the distribution suffix, but require the whole numeric version.
      its('output') { should match(/\A#{Regexp.escape(expected_version)}(?:\s|\z)/) }
    end

    if os.debian?
      server_package = "postgresql-#{expected_version.split('.').first}"
      installed = command("dpkg-query -W -f='${Version}' #{server_package}")
      policy = command("apt-cache policy #{server_package}")

      [installed, policy].each do |query|
        describe query do
          its('exit_status') { should eq 0 }
        end
      end

      candidate = policy.stdout[/^\s*Candidate:\s*(\S+)/, 1]
      if candidate.nil? || candidate == '(none)'
        describe "Available updates for #{server_package}" do
          skip 'No APT candidate is available. Refresh trusted repository metadata and review the required security-patch level manually.'
        end
      elsif installed.exit_status == 0 && policy.exit_status == 0
        # Debian epochs, revisions and backports do not follow plain semver.
        comparison = "dpkg --compare-versions #{installed.stdout.strip.shellescape} ge #{candidate.shellescape}"
        describe command(comparison) do
          its('exit_status') { should eq 0 }
        end
      end
    elsif os.linux? || os.redhat?
      rpm_packages = command('rpm -qa | grep "postgres"').stdout.split("\n")

      rpm_packages.each do |packages|
        describe(packages) do
          it { should match expected_version }
        end
      end
    end
  end
end
