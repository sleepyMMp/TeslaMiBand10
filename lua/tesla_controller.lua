-- Tesla authenticated session and polling state machine. All bytes exchanged
-- here come from vehicle_link; no display value is synthesized on failure.
local M={REQUEST_TIMEOUT=4,PAIR_TIMEOUT=60,MAX_POLL_TIMEOUTS=3}

local function new(configuration)
 assert(type(configuration)=='table','configuration required')
 local Protocol=assert(configuration.Protocol,'Protocol required')
 local link=assert(configuration.link,'link required')
 local crypto=assert(configuration.crypto,'crypto required')
 local public_key=assert(configuration.public_key,'public_key required')
 local vin=assert(configuration.vin,'VIN required')
 assert(#public_key==65 and public_key:byte(1)==4,'invalid P-256 public key')
 assert(#vin==17,'VIN must be 17 bytes')
 local clock=assert(configuration.clock,'clock required')
 local log=configuration.log or function()end
 local on_change=configuration.on_change or function()end
 local on_session=configuration.on_session or function()end
 local self={desired=false,phase='disconnected',link_state='disconnected',last_error=nil}
 local session,poller=nil,Protocol.new_poller()
 local pending,incoming=nil,{}
 local park_clock=configuration.park_clock or clock
 local parked_since,last_park_sample
 local slow_group=nil
 local drive_since_slow=false
 local consecutive_poll_timeouts=0
 local pair_attempted=false
 local pair_started=nil
 local next_handshake=nil
 local handshake_diagnostic=nil
 local routing_address=public_key:sub(2,17)

 local function changed()on_change(self)end
 local function clear_values()poller=Protocol.new_poller();slow_group=nil;drive_since_slow=false end
 local function reset_session()
  if session then pcall(session.close_request)end
  session=nil;pending=nil;incoming={};next_handshake=nil
  consecutive_poll_timeouts=0
  parked_since,last_park_sample=nil,nil
  clear_values()
 end
 local function set_phase(phase,detail)
  local previous=self.phase
  self.phase=phase
  if detail~=nil then self.last_error=detail end
  if previous=='ready' and phase~='ready' then on_session(false,detail or phase)end
  if previous~=phase or detail~=nil then changed()end
  if phase=='ready' and previous~='ready' then on_session(true)end
 end
 local function make_session()
  return Protocol.new_session{domain=Protocol.DOMAIN_INFOTAINMENT,public_key=public_key,
   routing_address=routing_address,vin=vin,crypto=crypto,random_bytes=crypto.random_bytes}
 end
 local function start_handshake(now)
  if not link.crypto_idle() then return false end
  session=make_session()
  local encoded=session:start_handshake(now)
  pending={kind='handshake',session=session,encoded=encoded,sent=false}
  next_handshake=nil;set_phase('handshaking')
  return true
 end
 local function begin_pairing(now)
  if pair_started and now-pair_started>M.PAIR_TIMEOUT then
   reset_session();set_phase('error','车辆授权超时，请使用钥匙卡确认后重试');return
  end
  pair_started=pair_started or now
  if pair_attempted then
   if session then pcall(session.close_request)end
   session=nil;pending=nil;next_handshake=now+1;set_phase('pairing','请在中控台确认并使用 Tesla 钥匙卡')
   return
  end
  local encoded=Protocol.encode_add_key_request(public_key,0)
  session=nil;pending={kind='pair',encoded=encoded,sent=false}
  pair_attempted=true;set_phase('pairing','请在中控台确认并使用 Tesla 钥匙卡')
 end
 local function rehandshake(message,now)
  reset_session();next_handshake=now
  set_phase('handshaking',message)
 end
 local function send_pending()
  if not pending or pending.sent then return end
  local current=pending
  local ok,result,err=pcall(link.send,current.encoded)
  if not ok or not result then
   reset_session();set_phase('error',not ok and result or err or 'Tesla 消息发送失败');return
  end
  current.sent=true
  if current.kind~='poll' then log('Tesla '..current.kind..' queued, bytes='..#current.encoded)end
 end
 local function nonce_for(owner)
  if type(crypto.gcm_nonce)~='function' then return nil end
  local nonce,err=crypto.gcm_nonce(owner.key,owner.epoch,owner.counter+1)
  assert(nonce,err)
  return nonce
 end
 local function start_poll(group,now)
  if not session or not session.ready then return end
  local categories={group}
  local options={nonce=nonce_for(session),ttl=10}
  local encoded,details=session:request_vehicle_data(categories,now,options)
  if not encoded then
   if details and (details.resync or details.code=='request_busy') then rehandshake(details.message,now)
   else set_phase('error',details and details.message or '车辆数据请求失败')end
   return
  end
  pending={kind='poll',group=group,session=session,encoded=encoded,sent=false}
 end
 local function receive(payload,now)
  if not pending or not pending.sent or pending.kind=='pair' then return end
  local current=pending
  if current.session~=session then return end
  local result,err=session:receive(payload,now)
  local outcome=result and 'ok' or (err and err.code) or 'ignored'
  local fault=err and err.fault
  if current.kind~='poll' or (err and err.code~='request_mismatch') then
   log('Tesla '..(current.group or current.kind)..' RX '..#payload..' '..outcome..(fault and (' '..fault) or ''))
  end
  if result then
   consecutive_poll_timeouts=0
   if current.kind=='handshake' then
    handshake_diagnostic=nil
    pending=nil;pair_attempted=false;pair_started=nil;set_phase('ready')
   else
    pending=nil
    local data=result.vehicle_data
    if data then poller:update(data,now)else poller:fail(current.group,now)end
    if current.group=='drive' then
     if result.counter~=nil and data and data.gear=='P' and (not data.speed_kmh or data.speed_kmh==0) then
      local stamp=park_clock()
      if not last_park_sample or stamp<last_park_sample or stamp-last_park_sample>6 then
       parked_since=stamp
      end
      last_park_sample=stamp
      if stamp-parked_since>=30 then
       log('P 挡持续 30 秒，断开车辆')
       self.disconnect()
       self.parked=true
       return
      end
     else
      parked_since,last_park_sample=nil,nil
     end
    end
    changed()
   end
   return
  end
  if current.kind=='handshake' then
   current.reply_count=(current.reply_count or 0)+1
   current.last_reply=err and err.code or 'ignored'
  end
  if not err then return end
  if err.code=='handshake_status' then log(err.message)end
  if err.code=='request_mismatch' or err.code=='no_pending_request' or err.code=='handshake_without_session_info' then return end
  if err.code=='key_not_paired' then begin_pairing(now);return end
  if err.session_updated and session.ready then
   consecutive_poll_timeouts=0
   pending=nil;set_phase('ready');return
  end
  if current.kind=='poll' then poller:fail(current.group,now)end
  if err.resync or err.code=='authentication_tag' or err.code=='session_info_tag'
   or err.code=='stale_session_info' or err.code=='vehicle_key_changed' then
   rehandshake(err.message,now);return
  end
  pending=nil
  if current.kind=='handshake' then rehandshake(err.message,now)
  else session:close_request();set_phase('ready',err.message);changed()end
 end

 function self.on_message(payload)
  if type(payload)=='string' and #payload<=1024 then incoming[#incoming+1]=payload end
 end
 function self.on_sent(payload)
  if pending and pending.sent and pending.encoded==payload then
   if pending.kind~='poll' then log('Tesla '..pending.kind..' write complete')end
   if pending.kind=='pair' then
    pending=nil;next_handshake=clock()+1;set_phase('pairing','钥匙注册请求已发送，请完成车辆确认')
   else
    pending.deadline=clock()+M.REQUEST_TIMEOUT
   end
  end
 end
 function self.on_link_state(state,detail)
  self.link_state=state
  if state=='ready' then
   if self.desired and not session and not pending and self.phase~='pairing' and self.phase~='error' then
    next_handshake=clock();set_phase('handshaking')
   end
  else
   if session or pending or self.phase=='ready' then reset_session()end
   if state=='failed' then set_phase('error',detail or 'BLE 通信异常')
   elseif state=='disconnected' then pair_attempted=false;pair_started=nil;set_phase('disconnected')
   elseif self.desired then set_phase('connecting',detail)end
  end
  changed()
 end
 function self.connect()
  self.parked=false;self.desired=true;self.last_error=nil
  if self.phase=='error' and self.link_state=='ready' then
   pair_attempted=false;pair_started=nil;reset_session();next_handshake=clock();set_phase('handshaking')
   return true
  end
  return link.connect()
 end
 function self.disconnect()
  self.parked=false;self.desired=false;reset_session();pair_attempted=false;pair_started=nil
  set_phase('disconnected');return link.disconnect()
 end
 function self.click()
  if self.phase=='disconnected' or self.phase=='error' or self.link_state=='backoff' then return self.connect()end
  return false,'连接任务已存在'
 end
 function self.tick()
  local now=clock()
  if not self.desired then
   incoming={};return
  end
  if pending and pending.sent and not pending.deadline and not link.crypto_idle() then return end
  local queued=incoming;incoming={}
  for _,payload in ipairs(queued)do receive(payload,now)end
  if not self.desired then return end
  if pending and pending.deadline and now>pending.deadline then
   local current=pending
   if current.kind=='poll' then
    poller:fail(current.group,now)
    session:close_request();pending=nil
    consecutive_poll_timeouts=consecutive_poll_timeouts+1
    log('Tesla '..current.group..' timeout '..consecutive_poll_timeouts)
    if consecutive_poll_timeouts>=M.MAX_POLL_TIMEOUTS then
     rehandshake('连续三次车辆数据请求超时',now)
    end
   elseif current.kind=='handshake' then
    handshake_diagnostic=current.reply_count
     and string.format('写入完成，收到 %d 帧（%s）',current.reply_count,current.last_reply or 'ignored')
     or '写入完成，未收到完整回复'
    log('Tesla handshake response timeout')
    rehandshake('Tesla 握手响应超时',now)
   end
  end
  if self.link_state~='ready' then changed();return end
  if pending then
   send_pending();changed();return
  end
  if self.phase=='error' then changed();return end
  if self.phase=='pairing' and pair_started and now-pair_started>M.PAIR_TIMEOUT then
   begin_pairing(now);changed();return
  end
  if next_handshake and now>=next_handshake then
   if start_handshake(now) then send_pending()end
   changed();return
  end
  if self.phase=='pairing' then
   if pair_started and now-pair_started>M.PAIR_TIMEOUT then begin_pairing(now)end
   changed();return
  end
  if self.phase=='handshaking' and not session then
   if start_handshake(now) then send_pending()end
   changed();return
  end
  if self.phase~='ready' or not session or not session.ready or not link.crypto_idle() then changed();return end
  local due=poller:poll_due(now)
  if due.slow and not slow_group then slow_group='charge'end
  if slow_group and (drive_since_slow or not due.drive) then
   local group=slow_group
   slow_group=group=='charge' and 'climate' or nil
   drive_since_slow=false
   start_poll(group,now)
  elseif due.drive then
   drive_since_slow=true
   start_poll('drive',now)
  end
  if pending then send_pending()end
  changed()
 end
 function self.snapshot()
  local now=clock()
  local values=poller:snapshot(now)
  local ble_state='disconnected'
  if self.phase=='error' or self.link_state=='failed' then ble_state='error'
  elseif self.phase=='ready' and self.link_state=='ready' then ble_state='connected'
  elseif self.desired or self.link_state~='disconnected' then ble_state='connecting'end
  local target=type(link.target)=='table' and link.target or nil
  local display_error=link.error
  if not display_error and self.phase~='ready' and self.phase~='disconnected' then display_error=self.last_error end
  if display_error=='Tesla 握手响应超时' and handshake_diagnostic then
   display_error=display_error..'\n'..handshake_diagnostic
  end
  local connection={phase=self.phase,link_state=self.link_state,message=link.message,
   error=display_error,retry_at=link.retry_at,now=now}
  if target and type(target.name)=='string' and type(target.address)=='string' then
   connection.target={name=target.name,address=target.address}
  end
  return {speed_kmh=values.speed_kmh,power_kw=values.power_kw,
   soc=values.usable_battery_level or values.battery_level,
   range_km=values.battery_range_km or values.est_battery_range_km or values.ideal_battery_range_km,
   inside_c=values.inside_temp_celsius,outside_c=values.outside_temp_celsius,ble_state=ble_state,
   connection=connection}
 end
 return self
end
M.new=new
return M
