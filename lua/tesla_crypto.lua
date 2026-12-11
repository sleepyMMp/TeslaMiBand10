-- Synchronous Tesla crypto RPC client. The caller must invoke it only while
-- vehicle_link is idle; unrelated native events are returned to that link.
local M={MAX_INPUT=514}

local function valid_private_key(value)
 return type(value)=='string' and #value==32
end

function M.new(options)
 assert(type(options)=='table','options required')
 local transport=options.transport
 local get_transport=options.get_transport
 assert(transport or get_transport,'transport or get_transport required')
 assert(valid_private_key(options.private_key),'private_key must be 32 bytes')
 assert(type(options.can_request)=='function','can_request required')
 assert(type(options.defer_event)=='function','defer_event required')
 local clock=options.clock or os.time
 local timeout=options.timeout or 5
 local max_polls=options.max_polls or 64
 local private_key=options.private_key
 local random_counter=0
 local self={}

 local function request(op,argument,data,expected_length)
  local current_transport=get_transport and get_transport() or transport
  if not current_transport then return nil,'native transport unavailable'end
  if not options.can_request() then return nil,'Tesla link is busy'end
  if current_transport.pending then return nil,'native transport is busy'end
  local ok,seq=pcall(current_transport.send,op,argument or 0,0,data)
  if not ok or not seq then return nil,not ok and seq or 'native request rejected'end
  local acked,response,response_status=false,nil,nil
  local deadline=clock()+timeout
  for _=1,max_polls do
   local polled,result=pcall(current_transport.poll)
   if not polled then return nil,result end
   if (result.dropped or 0)~=0 then return nil,'BLE control event lost during crypto RPC'end
   if (result.notification_lost or 0)~=0 then return nil,'BLE notification lost during crypto RPC'end
   if result.status==2 then return nil,'native BLE failed: '..tostring(result.error)end
   if result.completed then
    if result.completed.seq~=seq or result.completed.op~=op then
     return nil,'unexpected native completion during crypto RPC'
    end
    acked=true
    if (result.completed.rc or 0)~=0 then
     return nil,string.format('native crypto op %d failed %d',op,result.completed.rc)
    end
   end
   for _,event in ipairs(result.events or {})do
    if event.kind==13 and event.a==op and event.b==seq then
     if response~=nil then return nil,'duplicate crypto RPC response'end
     response,response_status=event.data,event.status
    elseif event.kind==13 then
     return nil,'stale crypto RPC response'
    else
     options.defer_event(event)
    end
   end
   if response~=nil and acked then
    if response_status~=0 then
     return nil,string.format('native crypto op %d failed %d',op,response_status)
    end
    if #response~=expected_length then
     return nil,string.format('crypto RPC op %d returned %d bytes, expected %d',op,#response,expected_length)
    end
    return response
   end
   if clock()>deadline then return nil,'crypto RPC timeout'end
  end
  return nil,'crypto RPC poll limit exceeded'
 end

 function self.public_key()
  return request(14,0,private_key,65)
 end
 function self.derive_key(vehicle_public_key)
  if type(vehicle_public_key)~='string' or #vehicle_public_key~=65 then return nil,'invalid vehicle public key'end
  return request(15,0,private_key..vehicle_public_key,16)
 end
 function self.sha256(data)
  if type(data)~='string' or #data>M.MAX_INPUT then return nil,'SHA-256 input too large'end
  return request(13,0,data,32)
 end
 function self.session_info_key(key)
  if type(key)~='string' or #key~=16 then return nil,'invalid session key'end
  return request(16,0,key,32)
 end
 function self.hmac_sha256(key,data)
  if type(key)~='string' or type(data)~='string' or #key+#data>M.MAX_INPUT then
   return nil,'HMAC input too large'
  end
  return request(19,#key,key..data,32)
 end
 function self.aes_gcm_encrypt(key,nonce,plaintext,aad)
  if type(key)~='string' or #key~=16 or type(nonce)~='string' or #nonce~=12
   or type(plaintext)~='string' or type(aad)~='string'
   or 16+12+#aad+#plaintext>M.MAX_INPUT then return nil,'AES-GCM input invalid or too large'end
  local result,err=request(17,#aad,key..nonce..aad..plaintext,#plaintext+16)
  if not result then return nil,err end
  return result:sub(1,#plaintext),result:sub(#plaintext+1)
 end
 function self.aes_gcm_decrypt(key,nonce,ciphertext,aad,tag)
  if type(key)~='string' or #key~=16 or type(nonce)~='string' or #nonce~=12
   or type(ciphertext)~='string' or type(aad)~='string' or type(tag)~='string' or #tag~=16
   or 16+12+#aad+#ciphertext+#tag>M.MAX_INPUT then return nil,'AES-GCM input invalid or too large'end
  return request(18,#aad,key..nonce..aad..ciphertext..tag,#ciphertext)
 end
 function self.random_bytes(length)
  assert(math.type(length)=='integer' and length>=1 and length<=32,'random length must be 1..32')
  random_counter=(random_counter+1)&0xffffffff
  local stamp=math.floor(clock()*1000)&0xffffffff
  local material='TeslaDashboard UUID\0'..string.pack('>I4I4',random_counter,stamp)
  local digest,err=request(19,#private_key,private_key..material,32)
  if not digest then return nil,err end
  return digest:sub(1,length)
 end
 function self.gcm_nonce(key,epoch,counter)
  if type(key)~='string' or #key~=16 or type(epoch)~='string' or #epoch~=16
   or math.type(counter)~='integer' or counter<0 or counter>0xffffffff then
   return nil,'invalid deterministic nonce arguments'
  end
  -- A GCM nonce must be unique, not unpredictable. The vehicle session counter
  -- and epoch make this HMAC-derived nonce unique even across watch reboots.
  local material='TeslaDashboard nonce\0'..epoch..string.pack('>I4',counter)
  local digest,err=request(19,#key,key..material,32)
  if not digest then return nil,err end
  return digest:sub(1,12)
 end
 return self
end

return M
