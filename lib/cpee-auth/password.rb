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

require 'openssl'
require 'securerandom'

module CPEE
  module Auth
    # salted scrypt hashes: scrypt$N$r$p$salt$hash, used by the service and tools/cpee-auth
    module Password
      LENGTH = (12..200)
      N, R, P = 2**14, 8, 5

      def self::derive(password,salt,n,r,p) #{{{
        OpenSSL::KDF.scrypt(password.b, salt: [salt].pack('H*'), N: n.to_i, r: r.to_i, p: p.to_i, length: 32).unpack1('H*')
      end #}}}
      def self::create(password) #{{{
        salt = SecureRandom.hex(16)
        ['scrypt',N,R,P,salt,derive(password,salt,N,R,P)].join('$')
      end #}}}
      # without a stored hash the same work is done, so that the response time does not tell
      # if a user exists
      def self::valid?(stored,password) #{{{
        _, n, r, p, salt, hash = (stored || "scrypt$#{N}$#{R}$#{P}$#{'0' * 32}$#{'0' * 64}").split('$')
        OpenSSL.secure_compare(hash,derive(password,salt,n,r,p)) && !stored.nil?
      end #}}}
    end
  end
end
