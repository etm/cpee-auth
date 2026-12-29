Gem::Specification.new do |s|
  s.name             = "cpee-auth"
  s.version          = "1.0.0"
  s.platform         = Gem::Platform::RUBY
  s.license          = "LGPL-3.0-or-later"
  s.summary          = "TOTP login and nginx auth_request backend for the cloud process execution engine (cpee.org)"

  s.description      = "see http://cpee.org"

  # server/ explicitly, as it also contains users, invitations and the secret after running it
  s.files            = Dir['{tools/**/*,lib/**/*,ui/**/*}'] + %w(server/auth server/auth.conf LICENSE Rakefile cpee-auth.gemspec README.md AUTHORS)
  s.require_path     = 'lib'
  s.extra_rdoc_files = ['README.md']
  s.bindir           = 'tools'
  s.executables      = ['cpee-auth']

  s.required_ruby_version = '>=2.7.0'

  s.authors          = ['Juergen eTM Mangler']

  s.email            = 'juergen.mangler@gmail.com'
  s.homepage         = 'http://cpee.org/'

  s.add_runtime_dependency 'riddl', '~> 1.0'
  s.add_runtime_dependency 'net-smtp', '~> 0.5'
  s.add_runtime_dependency 'rqrcode_core', '~> 2.0'
end
