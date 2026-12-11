-- Tesla GATT byte-stream link. While the UI is suspended, the configured
-- native worker only preserves a ready link; Lua reconnects after wake.
local M={}
local SERVICE='00000211-b2d1-43f0-9b88-960cebf8b91e'
local TX='00000212-b2d1-43f0-9b88-960cebf8b91e'
local RX='00000213-b2d1-43f0-9b88-960cebf8b91e'
local MAX_MESSAGE=1024
local ATT_ATTRIBUTE_NOT_FOUND=0x0a
local function require_state(value,message)
 if not value then error(message,0)end
 return value
end
local function uuid(data)
 if #data~=20 then return nil end
 local kind=data:byte(1)
 if kind==2 then return string.format('0000%04x-0000-1000-8000-00805f9b34fb',string.unpack('<I2',data,5))end
 if kind==4 then return string.format('%08x-0000-1000-8000-00805f9b34fb',string.unpack('<I4',data,5))end
 if kind~=16 then return nil end
 local reversed={}
 for i=20,5,-1 do reversed[#reversed+1]=string.format('%02x',data:byte(i))end
 local h=table.concat(reversed)
 return h:sub(1,8)..'-'..h:sub(9,12)..'-'..h:sub(13,16)..'-'..h:sub(17,20)..'-'..h:sub(21)
end
local function advertisement(data,local_name)
 if #data<11 or 11+data:byte(11)>#data then return nil end
 local raw=data:sub(1,6);local address={}
 for i=6,1,-1 do address[#address+1]=string.format('%02X',raw:byte(i))end
 local ad=data:sub(12,11+data:byte(11));local i=1;local matched=false
 while i<=#ad do
  local n=ad:byte(i);if n==0 then break end
  if n<1 or i+n>#ad then return nil end
  local kind=ad:byte(i+1)
  if (kind==8 or kind==9) and ad:sub(i+2,i+n)==local_name then matched=true end
  i=i+n+1
 end
 if not matched then return nil end
 return {raw=raw,address=table.concat(address,':'),name=local_name}
end
function M.new(opts)
 opts=require_state(type(opts)=='table' and opts,'opts is required')
 require_state(type(opts.local_name)=='string' and #opts.local_name>0,'opts.local_name is required')
 local clock=opts.clock or os.time
 local factory=opts.factory or opts.transport_factory
 require_state(factory==nil or type(factory)=='function','factory must be a function')
 local direct=opts.transport;local used_direct=false
 local on_state=opts.on_state or function()end
 local on_message=opts.on_message or function()end
 local on_sent=opts.on_sent or function()end
 local initial_delay=opts.reconnect_delay or 1
 local maximum_delay=opts.reconnect_max or 30
 require_state(initial_delay>=0 and maximum_delay>=initial_delay,'invalid reconnect backoff')
 local mtu=opts.mtu or 20
 require_state(math.type(mtu)=='integer' and mtu>=6 and mtu<=517,'invalid MTU')
 local s={state='disconnected',message='未连接',auto_reconnect=not not opts.auto_reconnect,mtu=mtu,chunk_size=mtu-3}
 local transport,active,desired=nil,false,false
 local suspended=false
 local generation,op,next_op
 local target,tesla_service,attr_handles,attr_index
 local tx,rx_buffer,rx_at,rx_pending=nil,'',nil,{}
 local retry_at,next_delay=nil,initial_delay
 local external_events={}
 local scan_deadline,scan_stopped_early
 local disconnect_acked,disconnect_deadline,last_connected=false,nil,0
 local fail,start_cycle,handle_notification,finish_disconnect
 local function emit(state,detail)
  s.message=state=='failed' and detail or s.message
  on_state(state,detail)
 end
 local function clear_rx()
  rx_buffer='';rx_at=nil;rx_pending={}
 end
 local function clear_gatt()
  target=nil;tesla_service=nil;attr_handles=nil;attr_index=nil
  s.target=nil;s.tx_handle=nil;s.rx_handle=nil
 end
 local function clear_link()
  generation=nil;op=nil;next_op=nil;tx=nil;scan_deadline=nil;scan_stopped_early=nil
  disconnect_acked=false;disconnect_deadline=nil
  clear_gatt();clear_rx()
 end
 local function close_transport(t)
  if t and t.close then pcall(t.close)end
 end
 fail=function(message)
  message=tostring(message)
  local old=transport;transport=nil;active=false
  clear_link();close_transport(old)
  s.error=message;s.state='failed';retry_at=nil;s.retry_at=nil
  emit('failed',message)
  if desired and s.auto_reconnect and s.state=='failed' then
   local delay=next_delay;retry_at=clock()+delay;s.retry_at=retry_at;s.retry_delay=delay
   next_delay=math.min(maximum_delay,next_delay*2)
   s.state='backoff';emit('backoff',delay)
  end
  return false
 end
 local function acquire()
  if direct and not used_direct then used_direct=true;return direct end
  if factory then return require_state(factory(),'factory returned no transport')end
  error('重新连接需要 opts.factory',0)
 end
 start_cycle=function()
  retry_at=nil;s.retry_at=nil;clear_link()
  local ok,result=pcall(acquire)
  if not ok then fail(result);return end
  transport=result;active=true
  if transport.start then
   local ok_start,started,start_error=pcall(transport.start)
   if not ok_start or started==false then
    fail(not ok_start and started or start_error or 'native attach failed');return
   end
  end
  s.state='attaching';s.error=nil;s.message='正在连接 '..opts.local_name
  next_op={cmd=1,data=opts.local_name}
  emit('attaching')
 end
 local function submit(c)
  op={cmd=c.cmd,a=c.a or 0,b=c.b or 0,data=c.data or '',event=c.event,done=c.done,deadline=clock()+15,chunk=c.chunk}
  local ok,seq=pcall(transport.send,op.cmd,op.a,op.b,op.data)
  if not ok or seq==nil then op=nil;fail(not ok and seq or 'BLE request was not accepted');return false end
  op.seq=seq;return true
 end
 local function queue(c)
  require_state(not next_op,'internal duplicate command')
  next_op=c
 end
 local function begin_connect()
  if not target then fail('未找到 '..opts.local_name);return end
  s.state='connecting';queue({cmd=4,data=target.raw,event=4,done=function()
   s.state='discovering';emit('discovering')
   queue({cmd=5,event=6,done=function()
    if not tesla_service then fail('未找到 Tesla Service');return end
    local count=tesla_service.last-tesla_service.first+1
    if count<1 or count>256 then fail('Tesla Service 属性范围异常');return end
    attr_handles={};for h=tesla_service.first,tesla_service.last do attr_handles[#attr_handles+1]=h end
    attr_index=1;s.state='enumerating';emit('enumerating')
    local function enumerate_next()
     if attr_index>#attr_handles then
      if not s.tx_handle or not s.rx_handle then fail('Tesla TX/RX 特征不完整');return end
      s.state='subscribing';emit('subscribing')
      queue({cmd=9,a=s.rx_handle,b=1,event=9,done=function()
       s.state='ready';s.error=nil;s.message='Tesla GATT 已就绪';next_delay=initial_delay
       emit('ready')
       local pending=rx_pending;rx_pending={}
       for _,data in ipairs(pending)do
        if not active or s.state~='ready' then break end
        handle_notification(data)
       end
      end})
      return
     end
     queue({cmd=6,a=attr_handles[attr_index],event=11,done=function()
      attr_index=attr_index+1;enumerate_next()
     end})
    end
    enumerate_next()
   end})
  end})
 end
 local function stop_scan()
  if s.state~='scanning' then return end
  s.state='scan_stopping';emit('scan_stopping')
  queue({cmd=3,event=3,done=begin_connect})
 end
 local function scan_started()
  scan_deadline=clock()+15
  if scan_stopped_early then begin_connect();return end
  s.state='scanning';emit('scanning')
  if target then stop_scan()end
 end
 local function write_done(current)
  if not tx then return end
  tx.offset=tx.offset+current.chunk
  if tx.offset<=#tx.frame then return end
  local payload=tx.payload;tx=nil;on_sent(payload)
 end
 local function pump()
  if not active or op or transport.pending then return end
  if next_op then local c=next_op;next_op=nil;submit(c);return end
  if s.state=='ready' and tx then
   if transport.frame_writes and s.chunk_size<=17 then
    local frame=tx.frame:sub(tx.offset,tx.offset+513)
    submit({cmd=8,a=s.tx_handle,b=s.chunk_size,data=frame,chunk=#frame,done=write_done})
    return
   end
   local data=tx.frame:sub(tx.offset,tx.offset+s.chunk_size-1)
   submit({cmd=8,a=s.tx_handle,data=data,event=8,chunk=#data,done=write_done})
  end
 end
 local function discovered(e)
  local u=uuid(e.data)
  if e.status==0 and u then
   if u==SERVICE then
    if tesla_service then fail('重复的 Tesla Service');return false end
    tesla_service={first=e.a,last=e.b}
   end
   return false
  end
  return true
 end
 local function attribute(e)
  if e.status~=0 or #e.data~=32 or not tesla_service then return end
  local h=string.unpack('<I2',e.data)
  if h<tesla_service.first or h>tesla_service.last or e.data:byte(25)~=3 then return end
  local u=uuid(e.data:sub(5,24));local props=string.unpack('<I4',e.data,29)
  if u==TX and props&8~=0 then
   if s.tx_handle and s.tx_handle~=h then fail('重复的 Tesla TX 特征');return end
   s.tx_handle=h
  elseif u==RX and props&16~=0 then
   if s.rx_handle and s.rx_handle~=h then fail('重复的 Tesla RX 特征');return end
   s.rx_handle=h
  end
 end
 handle_notification=function(data)
  local now=clock()
  if #data==0 then fail('RX 空通知');return end
  if rx_buffer~='' and rx_at and now-rx_at>1 then fail('RX 截断消息超时');return end
  rx_buffer=rx_buffer..data;rx_at=now
  while active and s.state=='ready' do
   if #rx_buffer<2 then break end
   local n=string.unpack('>I2',rx_buffer)
   if n==0 then fail('RX 消息长度为 0');return end
   if n>MAX_MESSAGE then fail('RX 消息长度 '..n..' 超过 1024');return end
   if #rx_buffer<n+2 then break end
   local payload=rx_buffer:sub(3,n+2);rx_buffer=rx_buffer:sub(n+3)
   rx_at=#rx_buffer>0 and now or nil
   on_message(payload)
  end
 end
 local function handle_event(e)
  if e.generation~=generation then return end
  if e.kind==5 then
   if s.state=='disconnecting' then finish_disconnect()else fail('Tesla 连接已断开')end
   return
  end
  if e.kind==1 and (s.state=='scan_starting' or s.state=='scanning') then
   local found=advertisement(e.data,opts.local_name)
   if found then target=found;s.target=found end
  elseif e.kind==3 and not (op and op.cmd==3) then
   scan_stopped_early=true
   if s.state=='scanning' then
    if target then begin_connect()else fail('扫描结束，未找到 '..opts.local_name)end
   end
  elseif e.kind==6 and op and op.cmd==5 then
   if discovered(e) then op.seen=true;op.event_rc=e.status end
   return
  elseif e.kind==11 and op and op.cmd==6 then
   attribute(e)
  elseif e.kind==10 and e.a==s.rx_handle then
   if s.state=='ready' then handle_notification(e.data)
   elseif op and op.cmd==9 then rx_pending[#rx_pending+1]=e.data end
   return
  end
  if not active or not op or e.kind~=op.event then return end
  if op.event>=7 and e.a~=op.a then return end
  op.seen=true;op.event_rc=e.status
  if op.cmd==9 and e.b~=1 then op.event_rc=op.event_rc~=0 and op.event_rc or -1 end
 end
 finish_disconnect=function()
  local old=transport;transport=nil;active=false;desired=false
  clear_link();close_transport(old);retry_at=nil;s.retry_at=nil
  s.error=nil;s.state='disconnected';s.message='已断开';emit('disconnected')
 end
 local function poll()
  local ok,r=pcall(transport.poll)
  if not ok then fail(r);return end
  if #external_events>0 then
   local queued=external_events;external_events={}
   local events={}
   for _,e in ipairs(queued)do events[#events+1]=e end
   for _,e in ipairs(r.events or {})do events[#events+1]=e end
   r.events=events
  end
  -- Advertisement samples may be superseded while the shared FIFO is saturated;
  -- native re-emits them, so only protocol control loss is fatal here.
  s.scan_dropped=(s.scan_dropped or 0)+(r.scan_dropped or 0)
  if (r.dropped or 0)>0 then fail('BLE 控制事件丢失 '..r.dropped);return end
  if (r.notification_lost or 0)>0 then fail('BLE 通知丢失 '..r.notification_lost);return end
  if r.status==2 then fail('原生 BLE 初始化失败 '..tostring(r.error));return end
  if rx_buffer~='' and rx_at and clock()-rx_at>1 then fail('RX 截断消息超时');return end
  last_connected=r.connected or 0
  if r.completed and op and r.completed.seq==op.seq then
   op.acked=true;op.rc=r.completed.rc or 0
   if op.cmd==1 and op.rc==0 then generation=r.generation end
  end
  for _,e in ipairs(r.events or {})do
   if not active then return end
   handle_event(e)
  end
  if not active then return end
  local current=op
  if current and current.acked and ((current.rc or 0)~=0 or not current.event or current.seen) then
   op=nil
   local rc=(current.rc or 0)~=0 and current.rc or (current.event_rc or 0)
   local missing_attribute=current.cmd==6 and rc==ATT_ATTRIBUTE_NOT_FOUND
   if rc~=0 and not missing_attribute then
    local detail=current.cmd==6 and string.format('（句柄 0x%04X）',current.a) or ''
    fail('BLE 操作 '..current.cmd..' 失败 '..rc..detail);return
   end
   if current.cmd==1 then
    s.state='scan_starting';emit('scan_starting');queue({cmd=2,event=2,done=scan_started})
   elseif current.cmd==10 then
    disconnect_acked=true
    if last_connected==0 then finish_disconnect();return end
   elseif current.done then current.done(current)end
  elseif current and clock()>current.deadline then
   fail('BLE 操作 '..current.cmd..' 超时');return
  end
  if not active then return end
  if s.state=='disconnecting' then
   if disconnect_acked and last_connected==0 then finish_disconnect();return end
   if disconnect_deadline and clock()>disconnect_deadline then fail('BLE 断开超时');return end
  end
  if s.state=='scanning' and scan_deadline and clock()>scan_deadline then fail('扫描 Tesla 超时');return end
  if rx_buffer~='' and rx_at and clock()-rx_at>1 then fail('RX 截断消息超时');return end
  pump()
 end
 function s.tick()
  if suspended then return end
  if not active then
   if desired and s.auto_reconnect and retry_at and clock()>=retry_at then start_cycle()else return end
  end
  if active then poll()end
 end
 function s.connect()
  if desired and (active or s.state=='backoff' or s.state=='disconnecting') then return false,'连接任务已存在'end
  desired=true;next_delay=initial_delay;s.error=nil
  start_cycle();return true
 end
 function s.send(payload)
  require_state(type(payload)=='string','payload must be a string')
  require_state(#payload>0 and #payload<=MAX_MESSAGE,'payload length must be 1..1024')
  require_state(not suspended and active and s.state=='ready','Tesla link is not ready')
  require_state(not tx and not op and not next_op,'上一条 Tesla 消息尚未发送完成')
  tx={payload=payload,frame=string.pack('>I2',#payload)..payload,offset=1}
  if transport.frame_writes then pump()end
  return active,s.error
 end
 function s.disconnect()
  if s.state=='disconnected' and not active then return false,'已经断开'end
  if s.state=='disconnecting' then return false,'断开任务已存在'end
  desired=false;suspended=false;retry_at=nil;s.retry_at=nil;tx=nil;clear_rx();clear_gatt()
  if not active then finish_disconnect();return true end
  if op or next_op or transport.pending then finish_disconnect();return true end
  s.state='disconnecting';s.message='正在断开';disconnect_acked=false;disconnect_deadline=clock()+15
  queue({cmd=10});emit('disconnecting');return true
 end
 function s.set_auto_reconnect(enabled)
  s.auto_reconnect=not not enabled
  if not s.auto_reconnect and s.state=='backoff' then
   retry_at=nil;s.retry_at=nil;s.state='failed';emit('failed',s.error)
  end
  return s.auto_reconnect
 end
 function s.get_transport()
  return transport
 end
 -- An RPC may defer BLE notifications until the next link tick. Those events
 -- must not block the remaining RPCs in the same cryptographic operation.
 function s.crypto_idle(allow_deferred_events)
  return not suspended and active and s.state=='ready' and not op and not next_op and not tx
   and not transport.pending and (allow_deferred_events or #external_events==0)
 end
 function s.suspend()
  if suspended then return true end
  suspended=true;tx=nil;clear_rx()
  if active and transport then
   local ok,err=pcall(transport.suspend)
   if not ok then suspended=false;fail(err);return false,err end
   s.state='suspended';s.message='熄屏，暂停扫描和重连';emit('suspended')
  end
  return true
 end
 function s.resume()
  if not suspended then return false,'连接未处于后台状态'end
  suspended=false
  if not active then return true end
  local ok,r=pcall(transport.resume)
  op=nil;next_op=nil;tx=nil;clear_rx();external_events={}
  if not ok then fail(r);return false,r end
  if r and r.background_active==0 and r.background_ready==1 and r.connected==2
   and r.tx_handle and r.tx_handle>0 and r.rx_handle and r.rx_handle>0 then
   generation=r.generation;s.tx_handle=r.tx_handle;s.rx_handle=r.rx_handle
   retry_at=nil;s.retry_at=nil;next_delay=initial_delay
   s.state='ready';s.error=nil;s.message='Tesla GATT 已就绪';emit('ready')
   return true
  end
  fail('已亮屏，准备重连')
  return false,s.error
 end
 function s.defer_event(event)
  require_state(type(event)=='table','deferred event must be a table')
  require_state(#external_events<64,'too many deferred BLE events')
  external_events[#external_events+1]=event
 end
 s.close=s.disconnect
 return s
end
M.SERVICE_UUID=SERVICE
M.TX_UUID=TX
M.RX_UUID=RX
M.uuid=uuid
M.MAX_MESSAGE=MAX_MESSAGE
return M
