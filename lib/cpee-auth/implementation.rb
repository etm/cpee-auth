#
# This file is part of CPEE-AUTH.
#
# CPEE-AUTH is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by the
# Free Software Foundation, either version 3 of the License, or (at your
# option) any later version.
#
# CPEE-AUTH is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with CPEE-AUTH (file LICENSE in the main directory). If not, see
# <http://www.gnu.org/licenses/>.

require 'riddl/server'
require 'json'
require 'openssl'
require 'securerandom'
require 'erb'
require 'fileutils'
require 'net/smtp'
require 'time'
require_relative 'password'

module CPEE
  module Auth
    SERVER = File.expand_path(File.join(__dir__,'implementation.xml'))
    USERNAME = /\A[a-zA-Z0-9_][a-zA-Z0-9_.+@\-]*\z/
    EMAIL = /\A[a-z0-9_][a-z0-9_.+\-]*@[a-z0-9\-]+(\.[a-z0-9\-]+)+\z/
    BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    INVITATION = /\A[A-Z2-7]{16}\z/
    INVITATION_DAYS = (1..365)
    ROLE = /\A[a-zA-Z0-9_\-]{1,50}\z/

    def self::user(opts,name) #{{{
      return nil unless name =~ USERNAME
      file = File.join(opts[:users_dir],name,'user.json')
      return nil unless File.file?(file)
      u = JSON.parse(File.read(file))
      return nil unless u.is_a?(Hash) && u['username'] == name && u['totp'].is_a?(String)
      u
    rescue JSON::ParserError, SystemCallError
      nil
    end #}}}
    # users created by hand (tools/cpee-auth) have no acknowledged attribute
    def self::active?(user) #{{{
      !user.nil? && user['acknowledged'] != false
    end #}}}
    def self::save(opts,user) #{{{
      dir = File.join(opts[:users_dir],user['username'])
      FileUtils.mkdir_p(dir)
      file = File.join(dir,'user.json')
      File.write(file + '.tmp',JSON.pretty_generate(user),perm: 0600)
      File.rename(file + '.tmp',file)
    end #}}}

    # an invitation can be used until it expires or is deleted. Older ones have no role
    def self::invitation(opts,key) #{{{
      return nil unless key =~ INVITATION
      { 'role' => opts[:default_role] }.merge(JSON.parse(File.read(File.join(opts[:invitations_dir],key + '.json'))))
    rescue JSON::ParserError, SystemCallError
      nil
    end #}}}
    def self::save_invitation(opts,invitation) #{{{
      FileUtils.mkdir_p(opts[:invitations_dir],mode: 0700)
      file = File.join(opts[:invitations_dir],invitation['key'] + '.json')
      File.write(file + '.tmp',JSON.pretty_generate(invitation),perm: 0600)
      File.rename(file + '.tmp',file)
    end #}}}
    # nil if it does not exist or has expired
    def self::valid_invitation(opts,key) #{{{
      i = invitation(opts,key)
      i if i && i['expires'] > Time.now.to_i
    end #}}}
    # newest first, including the users that registered with it
    def self::invitations(opts) #{{{
      users = Dir.children(opts[:users_dir]).filter_map{ |n| user(opts,n) }.group_by{ |u| u['invitation'] }
      Dir.glob(File.join(opts[:invitations_dir],'*.json')).filter_map do |f|
        invitation(opts,File.basename(f,'.json'))
      end.sort_by{ |i| -i['created'] }.map do |i|
        i.merge('users' => (users[i['key']] || []).map{ |u| u['username'] }.sort)
      end
    end #}}}

    # 401, 403, or nil for a logged in admin
    def self::denied(user) #{{{
      if user.nil?
        401
      elsif user['role'] != 'admin'
        403
      end
    end #}}}

    def self::otpauth(opts,user) #{{{
      issuer = ERB::Util.url_encode(opts[:issuer])
      "otpauth://totp/#{issuer}:#{ERB::Util.url_encode(user['username'])}?secret=#{user['totp']}&issuer=#{issuer}"
    end #}}}

    # external url of the ui dir (tools/cpee-auth cpui), for links in mails
    def self::ui(opts) #{{{
      opts[:ui].sub(/\/*\z/,'/')
    end #}}}

    # without :smtp: the mail is only written to the log, for testing
    def self::mail(opts,to,subject,body) #{{{
      from = opts[:mail_from][/<([^>]+)>/,1] || opts[:mail_from]
      msg = <<~END.gsub(/\r?\n/,"\r\n")
        From: #{opts[:mail_from]}#{"\nReply-To: #{opts[:mail_reply_to]}" if opts[:mail_reply_to]}
        To: #{to}
        Subject: #{subject}
        Date: #{Time.now.rfc2822}
        Message-ID: <#{SecureRandom.uuid}@#{from[/@(.*)\z/,1] || 'localhost'}>
        MIME-Version: 1.0
        Content-Type: text/plain; charset=utf-8
        Content-Transfer-Encoding: 8bit

        #{body}
      END
      if (s = opts[:smtp])
        # net/smtp only knows :always, :auto and false, true would silently mean no encryption
        starttls = { nil => :auto, true => :always }.fetch(s[:starttls],s[:starttls])
        Net::SMTP.start(s[:host], s[:port] || 587, user: s[:user], secret: s[:password], tls: s[:tls] || false, starttls: starttls) do |smtp|
          smtp.send_message msg, from, to
        end
      else
        puts msg
        $stdout.flush
      end
    end #}}}

    def self::base32_decode(str) #{{{
      bits = str.upcase.delete('= ').each_char.map do |c|
        i = BASE32.index(c) or raise ArgumentError, 'invalid base32'
        i.to_s(2).rjust(5,'0')
      end.join
      bits.scan(/.{8}/).map{ |b| b.to_i(2) }.pack('C*')
    end #}}}
    def self::base32_encode(bytes) #{{{
      bytes.unpack1('B*').scan(/.{1,5}/).map{ |b| BASE32[b.ljust(5,'0').to_i(2)] }.join
    end #}}}

    # RFC 6238 TOTP, SHA1, 6 digits, 30s steps (what all authenticator apps do by default)
    def self::totp(secret,step) #{{{
      hmac = OpenSSL::HMAC.digest('SHA1', base32_decode(secret), [step].pack('Q>'))
      o = hmac[-1].ord & 0x0f
      ((hmac[o,4].unpack1('N') & 0x7fffffff) % 1_000_000).to_s.rjust(6,'0')
    end #}}}

    # accepts the previous, current and next code; a code (time step) can only be used once
    def self::verify_code(opts,user,code) #{{{
      now = Time.now.to_i / 30
      last = opts[:used][user['username']] || 0
      step = (now-1..now+1).find do |s|
        s > last && OpenSSL.secure_compare(totp(user['totp'],s),code)
      end
      opts[:used][user['username']] = step if step
      !step.nil?
    rescue ArgumentError
      false
    end #}}}

    def self::throttled?(opts,name) #{{{
      f = opts[:failures][name]
      return false if f.nil?
      if Time.now.to_i - f[:since] > opts[:lockout_time]
        opts[:failures].delete(name)
        false
      else
        f[:count] >= opts[:max_failures]
      end
    end #}}}
    def self::fail!(opts,name) #{{{
      opts[:failures][name] ||= { :count => 0, :since => Time.now.to_i }
      opts[:failures][name][:count] += 1
    end #}}}

    # lazy, because daemonite merges a -c config file only after implementation() ran
    def self::secret(opts) #{{{
      opts[:secret] ||= begin
        unless File.exist?(opts[:secret_file])
          File.write(opts[:secret_file],SecureRandom.hex(32))
          File.chmod(0600,opts[:secret_file])
        end
        File.read(opts[:secret_file]).strip
      end
    end #}}}

    # the user's totp key and password hash are part of the signature, so replacing one of
    # them invalidates all sessions
    def self::sign(opts,user,expires) #{{{
      OpenSSL::HMAC.hexdigest('SHA256', secret(opts), "#{user['username']}:#{expires}:#{user['totp']}:#{user['password']}")
    end #}}}
    # name, expires, signature
    def self::session_parts(opts,cookies) #{{{
      value = cookies.to_s.split(/;\s*/).map{ |c| c.split('=',2) }.find{ |k,_| k == opts[:cookie_name] }&.last
      value.to_s.split(':')
    end #}}}
    def self::session(opts,cookies) #{{{
      name, expires, mac = session_parts(opts,cookies)
      return nil if mac.nil? || expires.to_i < Time.now.to_i
      user = self::user(opts,name)
      return nil unless active?(user)
      return nil unless OpenSSL.secure_compare(sign(opts,user,expires),mac)
      user.dig('revoked',mac) ? nil : user
    end #}}}
    # sessions that logged out are remembered in the user until they would have expired
    def self::revoke(opts,cookies) #{{{
      user = session(opts,cookies)
      return if user.nil?
      _, expires, mac = session_parts(opts,cookies)
      revoked = (user['revoked'] || {}).reject{ |_,e| e < Time.now.to_i }
      save(opts,user.merge('revoked' => revoked.merge(mac => expires.to_i)))
    end #}}}
    def self::cookie(opts,value,max_age) #{{{
      c = "#{opts[:cookie_name]}=#{value}; Path=/; Max-Age=#{max_age}; HttpOnly; SameSite=Lax"
      c << "; Domain=#{opts[:cookie_domain]}" if opts[:cookie_domain]
      c << "; Secure" if opts[:cookie_secure]
      c
    end #}}}

    # only allow local paths, no //host or /\host
    def self::redirect(opts,target) #{{{
      if target.is_a?(String) && target =~ /\A\/(?![\/\\])/ && target !~ /[\\\x00-\x1f]/
        target
      else
        opts[:default_redirect]
      end
    end #}}}

    # not for admins, else access to their mailbox would be enough to replace password and
    # totp key. Not for users blocked by hand (no token)
    def self::renewable?(user) #{{{
      active?(user) ? user['role'] != 'admin' : !user['token'].nil?
    end #}}}
    # users that registered again have the new registration in renewal until it is confirmed
    def self::valid_token?(user,token) #{{{
      return false if user.nil? || !renewable?(user)
      registration = active?(user) ? user['renewal'] : user
      !registration.nil? && registration['token'].is_a?(String) && OpenSSL.secure_compare(registration['token'],token.to_s)
    end #}}}

    # errors are returned as status code + short reason, the ui renders them
    def self::reason(text) #{{{
      Riddl::Parameter::Complex.new('reason','text/plain',text)
    end #}}}

    class Check < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        user = Auth::session(opts,@h['COOKIE'])
        if user.nil?
          @status = 401
        elsif (roles = @h['X_REQUIRED_ROLE']) && !roles.split(/\s*,\s*/).include?(user['role'].to_s)
          @status = 403
        else
          @headers << Riddl::Header.new('X-User',user['username'])
          @headers << Riddl::Header.new('X-Role',user['role'].to_s)
          # urlencoded, as headers are ascii only. Users created by hand may have no name
          name = user.values_at('firstname','lastname').compact.join(' ')
          @headers << Riddl::Header.new('X-Name',ERB::Util.url_encode(name)) unless name.empty?
        end
        nil
      end
    end #}}}

    # returns the (checked) redirect target, the ui navigates there
    class Login < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        name = @p[0].value
        name = name.downcase if name.include?('@')
        password = @p[1].value.to_s
        code = @p[2].value
        redirect = @p[3]&.value

        if Auth::throttled?(opts,name)
          @status = 429
          return nil
        end

        # password first, a wrong one must not use up the code
        user = Auth::user(opts,name)
        if Password::valid?(user&.dig('password'),password) && Auth::active?(user) && Auth::verify_code(opts,user,code)
          opts[:failures].delete(name)
          expires = Time.now.to_i + opts[:session_lifetime]
          @headers << Riddl::Header.new('Set-Cookie',Auth::cookie(opts,"#{name}:#{expires}:#{Auth::sign(opts,user,expires)}",opts[:session_lifetime]))
          Riddl::Parameter::Complex.new('target','text/plain',Auth::redirect(opts,redirect))
        else
          Auth::fail!(opts,name)
          @status = 401
          nil
        end
      end
    end #}}}

    class Register < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        # organisation and user-id are optional, i.e. can be empty or missing
        values = { 'organisation' => '', 'user-id' => '' }.merge(@p.to_h{ |e| [e.name, e.value.to_s.strip] })
        values['email'] = values['email'].downcase
        values['invitation'] = values['invitation'].upcase.delete(' -')

        # first, so that nothing about existing users is told without an invitation
        invitation = Auth::valid_invitation(opts,values['invitation'])
        if invitation.nil?
          @status = 400
          return Auth::reason('invitation')
        end
        if %w(firstname lastname).any?{ |k| values[k].empty? } ||
           %w(firstname lastname organisation user-id).any?{ |k| values[k].length > 200 || values[k] =~ /[\x00-\x1f]/ }
          @status = 400
          return Auth::reason('fields')
        end
        if values['email'] !~ EMAIL || values['email'].length > 200
          @status = 400
          return Auth::reason('email')
        end
        # a registration can be repeated, e.g. when the mail or the totp key got lost, but
        # only one mail per :mail_interval:
        existing = Auth::user(opts,values['email'])
        if existing && !Auth::renewable?(existing)
          @status = 409
          return nil
        end
        if existing && Time.now.to_i - existing['mailed'].to_i < opts[:mail_interval]
          @status = 429
          return nil
        end

        # without password, only the owner of the address may set it, when confirming
        user = {
          'username'     => values['email'],
          'firstname'    => values['firstname'],
          'lastname'     => values['lastname'],
          'organisation' => values['organisation'],
          'user-id'      => values['user-id'],
          'email'        => values['email'],
          'invitation'   => values['invitation'],
          'totp'         => Auth::base32_encode(SecureRandom.random_bytes(20)),
          'role'         => invitation['role'],
          'acknowledged' => false,
          'token'        => SecureRandom.hex(16),
          'mailed'       => Time.now.to_i
        }
        if Auth::active?(existing)
          # everything stays as it is until the link is confirmed, the role also after that
          renewal = user.reject{ |k,_| %w(username role acknowledged mailed).include?(k) }
          Auth::save(opts,existing.merge('mailed' => user['mailed'], 'renewal' => renewal))
        else
          Auth::save(opts,user)
        end

        link = Auth::ui(opts) + "confirm.html?user=#{ERB::Util.url_encode(user['username'])}&token=#{user['token']}"
        note = if Auth::active?(existing)
          "You already have an account. Confirming REPLACES its password and authenticator\nkey. If you did not request this, ignore this mail, and nothing will change."
        else
          'If you did not register, please ignore this mail.'
        end
        begin
          Auth::mail(opts,user['email'],'Confirm your registration',<<~END)
            Dear #{user['firstname']} #{user['lastname']},

            please confirm your registration by opening the following link. You will
            then choose a password, and be shown a QR code to set up an authenticator
            app for logging in.

            #{link}

            #{note}
          END
        rescue StandardError => e
          $stderr.puts "mail to #{user['email']} failed: #{e.message}"
          if existing
            Auth::save(opts,existing)
          else
            FileUtils.rm_rf(File.join(opts[:users_dir],user['username']))
          end
          @status = 502
        end
        nil
      end
    end #}}}

    # only checks the link, a plain GET must not consume it, mail scanners prefetch links
    class ConfirmCheck < Riddl::Implementation #{{{
      def response
        @status = 404 unless Auth::valid_token?(Auth::user(@a[0],@p[0].value),@p[1].value)
        nil
      end
    end #}}}

    # sets the password, returns the otp key exactly once
    class Confirm < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        user = Auth::user(opts,@p[0].value)
        password = @p[2].value.to_s
        if Auth::valid_token?(user,@p[1].value)
          # the link stays valid, for another try
          unless Password::LENGTH.include?(password.length)
            @status = 400
            return Auth::reason('password')
          end
          user.merge!(user.delete('renewal') || {})
          user['password'] = Password::create(password)
          user['acknowledged'] = true
          user.delete('token')
          Auth::save(opts,user)
          Riddl::Parameter::Complex.new('otp','application/json',JSON.generate(
            'username'  => user['username'],
            'firstname' => user['firstname'],
            'lastname'  => user['lastname'],
            'secret'    => user['totp'],
            'uri'       => Auth::otpauth(opts,user)
          ))
        else
          @status = 404
          nil
        end
      end
    end #}}}

    class Logout < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        Auth::revoke(opts,@h['COOKIE'])
        @headers << Riddl::Header.new('Set-Cookie',Auth::cookie(opts,'',0))
        @headers << Riddl::Header.new('Location',Auth::redirect(opts,@p[0]&.value))
        @status = 303
        nil
      end
    end #}}}

    class Invitations < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        if (@status = Auth::denied(Auth::session(opts,@h['COOKIE'])) || 200) == 200
          # the ui suggests it for new invitations
          @headers << Riddl::Header.new('X-Default-Role',opts[:default_role])
          Riddl::Parameter::Complex.new('invitations','application/json',JSON.generate(Auth::invitations(opts)))
        end
      end
    end #}}}

    class InvitationAdd < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        user = Auth::session(opts,@h['COOKIE'])
        days = @p[0].value.to_i
        role = @p[1]&.value || opts[:default_role]
        if (@status = Auth::denied(user) || 200) == 200
          if INVITATION_DAYS.include?(days) && role =~ ROLE
            now = Time.now.to_i
            Auth::save_invitation(opts,
              'key'     => Auth::base32_encode(SecureRandom.random_bytes(10)),
              'created' => now,
              'expires' => now + days * 86400,
              'role'    => role,
              'by'      => user['username']
            )
          else
            @status = 400
          end
        end
        nil
      end
    end #}}}

    class InvitationDelete < Riddl::Implementation #{{{
      def response
        opts = @a[0]
        invitation = Auth::invitation(opts,@r[-1])
        if (@status = Auth::denied(Auth::session(opts,@h['COOKIE'])) || 200) == 200
          if invitation.nil?
            @status = 404
          else
            File.unlink(File.join(opts[:invitations_dir],invitation['key'] + '.json'))
          end
        end
        nil
      end
    end #}}}

    def self::implementation(opts)
      opts[:users_dir]        ||= File.expand_path(File.join(__dir__,'users'))
      opts[:invitations_dir]  ||= File.expand_path(File.join(__dir__,'invitations'))
      opts[:secret_file]      ||= File.expand_path(File.join(__dir__,'auth.secret'))
      opts[:cookie_name]      ||= 'cpee_auth'
      opts[:cookie_secure]      = true if opts[:cookie_secure].nil?
      opts[:session_lifetime] ||= 12 * 3600
      opts[:default_redirect] ||= '/'
      opts[:max_failures]     ||= 5
      opts[:lockout_time]     ||= 300
      opts[:default_role]     ||= 'user'
      opts[:issuer]           ||= 'cpee-auth'
      opts[:mail_from]        ||= 'cpee-auth <noreply@localhost>'
      opts[:mail_interval]    ||= 2 * 86400
      opts[:ui]               ||= 'http://localhost/auth/ui/'
      opts[:expire_frequency] ||= 3600
      opts[:confirm_lifetime] ||= 2 * 86400
      opts[:failures]           = {}
      opts[:used]               = {}

      Proc.new do
        parallel do
          EM.add_periodic_timer(opts[:expire_frequency]) do ### remove expired failures, invitations and unconfirmed users
            opts[:failures].delete_if{ |_,f| Time.now.to_i - f[:since] > opts[:lockout_time] }
            Dir.glob(File.join(opts[:invitations_dir],'*.json')).each do |f|
              i = Auth::invitation(opts,File.basename(f,'.json'))
              FileUtils.rm_f(f) if i && i['expires'].to_i <= Time.now.to_i
            end
            Dir.glob(File.join(opts[:users_dir],'*')).each do |d|
              u = Auth::user(opts,File.basename(d))
              next if u.nil? || u['mailed'].to_i + opts[:confirm_lifetime] > Time.now.to_i
              FileUtils.rm_rf(d) if u['token']
              Auth::save(opts,u) if u.delete('renewal')
            end
          end
        end

        on resource do
          run Check, opts if get '*'
          on resource 'login' do
            run Login, opts if post 'login'
          end
          on resource 'logout' do
            run Logout, opts if get 'redirect'
          end
          on resource 'register' do
            run Register, opts if post 'register'
          end
          on resource 'confirm' do
            run ConfirmCheck, opts if get 'confirm'
            run Confirm, opts if post 'acknowledge'
          end
          on resource 'invitations' do
            run Invitations, opts if get
            run InvitationAdd, opts if post 'invitation'
            on resource '[A-Z2-7]{16}' do
              run InvitationDelete, opts if delete
            end
          end
        end
      end
    end
  end
end
