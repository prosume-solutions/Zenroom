--[[
--This file is part of zenroom
--
--Copyright (C) 2026 Dyne.org foundation
--
--ES384 scenario, contributed by PROSUME, modelled on zencode_es256.lua
--
--This program is free software: you can redistribute it and/or modify
--it under the terms of the GNU Affero General Public License as
--published by the Free Software Foundation, either version 3 of the
--License, or (at your option) any later version.
--
--This program is distributed in the hope that it will be useful,
--but WITHOUT ANY WARRANTY; without even the implied warranty of
--MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
--GNU Affero General Public License for more details.
--
--You should have received a copy of the GNU Affero General Public License
--along with this program.  If not, see <https://www.gnu.org/licenses/>.
--
--]]

local ES384 = require_once'es384'

local function public_key_f(obj)
	local res = schema_get(obj, '.')
	zencode_assert(
		ES384.pubcheck(res),
		'Public key is not a valid point on P-384'
	)
	return res
end

ZEN:add_schema(
    {
        es384_public_key = { import = public_key_f },
        es384_signature = { import = function(obj) return schema_get(obj, '.') end }
    }
)

-- generate a random private key
When('create es384 key',function()
	initkeyring'es384'
	ACK.keyring.es384 = ES384.keygen()
end)

-- generate the public key
When('create es384 public key',function()
	empty'es384 public key'
	local sk = havekey'es384'
	ACK.es384_public_key = ES384.pubgen(sk)
	new_codec('es384 public key', { zentype = 'e',
                                    encoding = 'base64'})
end)

local function _key_from_secret(sec)
   local sk = have(sec)
   initkeyring'es384'
   ES384.pubgen(sk) -- validates the secret key
   ACK.keyring.es384 = sk
end

When("create es384 key with secret key ''",
     _key_from_secret
)

When("create es384 key with secret ''",
     _key_from_secret
)

-- derive the private key from 64 bytes of key material (e.g. an HKDF
-- output): d = (okm mod (n - 1)) + 1
When("create es384 key derived from ''",function(okm)
	local m = have(okm)
	initkeyring'es384'
	ACK.keyring.es384 = ES384.derive_secret(m)
end)

When("create es384 public key with secret key ''",function(sec)
	local sk = have(sec)
	empty'es384 public key'
	ACK.es384_public_key = ES384.pubgen(sk)
	new_codec('es384 public key', { zentype = 'e',
                                    encoding = 'base64'})
end)

-- sign the exact bytes of an octet, or the serialization of a table
When("create es384 signature of ''",function(doc)
	local sk <const> = havekey'es384'
	local obj <const> = have(doc)
	empty'es384 signature'
    local ot <const> = type(obj)
    if iszen(ot) then
        ACK.es384_signature = ES384.sign(sk, obj:octet())
    elseif ot == 'table' then
        ACK.es384_signature = ES384.sign(sk, zencode_serialize(obj))
    else
        ACK.es384_signature = ES384.sign(sk, obj)
    end
	new_codec('es384 signature', { zentype = 'e',
                                   encoding = 'base64'})
end)

IfWhen("verify '' has a es384 signature in '' by ''",function(msg, sig, by)
	  local pk <const> = load_pubkey_compat(by, 'es384')
	  local m <const> = have(msg)
	  local s <const> = have(sig)
      local mt <const> = type(m)
      local tosign
      if iszen(mt) then
          tosign = m:octet()
      elseif mt == 'table' then
          tosign = zencode_serialize(m)
      else
          tosign = m
      end
      zencode_assert(
          ES384.verify(pk, tosign, s),
          'The es384 signature by '..by..' is not authentic'
      )
end)
