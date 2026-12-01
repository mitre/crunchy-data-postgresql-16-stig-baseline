control 'SV-261935' do
  title 'When updates are applied to the PostgreSQL software, any software components that have been replaced or made unnecessary must be removed.'
  desc "Previous versions of PostgreSQL components that are not removed from the information system after updates have been installed may be exploited by adversaries.

Some DBMSs' installation tools may remove older versions of software automatically from the information system. In other cases, manual review and removal will be required. In planning installations and upgrades, organizations must include steps (automated, manual, or both) to identify and remove the outdated modules.

A transition period may be necessary when both the old and the new software are required. This should be taken into account in the planning."
  desc 'check', 'To check software installed by packages, as the system administrator, run the following command:

$ sudo rpm -qa | grep postgres

If multiple versions of postgres are installed but are unused, this is a finding.'
  desc 'fix', 'Use package managers (RPM or apt-get) for installing PostgreSQL. Unused software is removed when
	updated.'
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000454-DB-000389'
  tag gid: 'V-261935'
  tag rid: 'SV-261935r1000810_rule'
  tag stig_id: 'CD16-00-009100'
  tag fix_id: 'F-65697r1000809_fix'
  tag cci: ['CCI-002617']
  tag nist: ['SI-2 (6)']

  if os.debian?
    expected_major = input('pg_version').to_s[/\A\d+/]
    describe 'The configured PostgreSQL major version' do
      subject { expected_major }
      it { should_not be_nil }
    end

    inventory = command("dpkg-query -W -f='${Package}\\t${db:Status-Status}\\n' 'postgresql*'")
    describe inventory do
      its('exit_status') { should eq 0 }
    end

    installed_packages = inventory.stdout.lines.map(&:split).select { |_, status| status == 'installed' }.map(&:first)
    versioned_packages = installed_packages.filter_map do |package_name|
      # Extension package versions (for example pgAudit 16.1) and common-package
      # versions are independent of the server version. Their package name
      # identifies the PostgreSQL major version they support.
      package_major = package_name[/\Apostgresql-(?:client-|server-dev-)?(\d+)(?:-|\z)/, 1]
      [package_name, package_major] if package_major
    end

    versioned_packages.each do |package_name, package_major|
      describe "Installed PostgreSQL component #{package_name}" do
        subject { package_major }
        it { should eq expected_major }
      end
    end

    if versioned_packages.empty?
      describe 'PostgreSQL package inventory' do
        skip 'No versioned PostgreSQL packages were found. Review a source or other non-package installation manually.'
      end
    elsif versioned_packages.any? { |_, major| major != expected_major }
      describe 'Use of additional PostgreSQL major versions' do
        skip 'Review whether other installed major versions are still used or covered by an approved upgrade transition; remove unused components.'
      end
    end
  elsif os.linux? || os.redhat?
    rpm_packages = command('rpm -qa | grep "postgres"').stdout.split("\n")

    rpm_packages.each do |packages|
      describe(packages) do
        it { should match input('pg_version') }
      end
    end
  end
end
