-- Tesla Dashboard product entry. Vehicle values come only from the authenticated
-- controller; every unavailable value remains '--' in the renderer.
local lvgl=require('lvgl')
local io_adapter={}
function io_adapter.run(command)local result=os.execute(command);return result==true or result==0 end
function io_adapter.read(path)local file=io.open(path,'rb');if not file then return nil end
 local data=file:read(16385);file:close();return data end
function io_adapter.remove(path)return os.remove(path)end
function io_adapter.write(path,data)local file=io.open(path,'wb');if not file then return false end
 local result=file:write(data);local closed=file:close();return result~=nil and closed~=nil end
local function unhex(value)
 assert(type(value)=='string' and #value%2==0 and value:match('^%x*$'),'invalid configured key')
 return(value:gsub('..',function(pair)return string.char(tonumber(pair,16))end))
end
local LOG_PATH='/tmp/o66-tesla.log'
local LOG_LIMIT=65536
local RECOVERY_LOG='/data/o66-tesla-recovery.log'
local RECOVERY_LIMIT=8192
local function append_log(path,limit,message)
 local line=tostring(os.time())..' '..tostring(message)..'\n'
 if #line>limit//2 then return false end
 local file=io.open(path,'ab')
 if not file then return false end
 if (file:seek('end') or 0)+#line>limit//2 then
  file:close()
  if os.rename then
   os.remove(path..'.1')
   os.rename(path,path..'.1')
  end
  file=io.open(path,'wb')
  if not file then return false end
 end
 local written=file:write(line)
 local closed=file:close()
 return written~=nil and closed~=nil
end
local function log(message)
 append_log(LOG_PATH,LOG_LIMIT,message)
end
local function checkpoint(message)
 if not append_log(RECOVERY_LOG,RECOVERY_LIMIT,message) then
  log('恢复记录写入失败：'..message)
 end
end
local now=0
local tick_ms=lvgl.tick_get
local last_tick=tick_ms and tick_ms()
local parked_screen_off=false
local function clock()return now end
local alive,active,busy,fatal=true,true,false,false
local close_pending=false
local close,sync_visibility
local next_checkpoint=60
local screen_on,visible=true,true
local controller,view,timer
local page='dashboard'
local animate_speed=Dashboard.speed_transition()
local band_battery
local log_snapshot
local function log_tail(path,limit)
 local file=io.open(path,'rb')
 if not file then return '' end
 local size=file:seek('end') or 0
 local offset=math.max(0,size-limit)
 file:seek('set',offset)
 local content=file:read(limit) or ''
 file:close()
 if offset>0 then content=content:gsub('^[^\n]*\n','',1)end
 return content
end
local function recent_log(path)
 local current=log_tail(path,8192)
 if #current>=8192 then return current end
 return log_tail(path..'.1',8192-#current)..current
end
local function read_log()
 local content=recent_log(LOG_PATH)
 local history=recent_log(RECOVERY_LOG)
 if history~='' then return content..'\n重启记录\n'..history end
 return content
end
local link
local function transport_factory()return BLE.new(native,profile,image,io_adapter)end
link=Link.new{local_name=VehicleConfig.local_name,transport=transport_factory(),factory=transport_factory,
 auto_reconnect=true,reconnect_delay=2,reconnect_max=30,clock=clock,
 on_state=function(state,detail)
  if state=='failed' and detail then log('BLE '..detail)end
  if controller then controller.on_link_state(state,detail)end
 end,
 on_message=function(payload)if controller then controller.on_message(payload)end end,
 on_sent=function(payload)if controller then controller.on_sent(payload)end end}
local crypto=Crypto.new{get_transport=link.get_transport,private_key=unhex(VehicleConfig.private_key_hex),
 can_request=function()return link.crypto_idle(true)end,
 defer_event=link.defer_event,clock=clock,timeout=5}
local next_screen_check,screen_warning=0,false
local function check_screen()
 if now<next_screen_check or controller.phase~='ready' or controller.link_state~='ready' then return end
 next_screen_check=now+2
 local transport=link.get_transport()
 if not transport then return end
 if not transport.screen_requested then
  local ok,err=pcall(transport.keep_screen_on,true)
  if not ok and not screen_warning then checkpoint('常亮重试失败：'..tostring(err))end
 end
 if not transport.screen_held and not screen_warning then
  log('常亮未生效，等待系统确认')
 elseif transport.screen_held and screen_warning then
  log('常亮会话已恢复')
 end
 screen_warning=not transport.screen_held
end
controller=Controller.new{Protocol=Protocol,link=link,crypto=crypto,vin=VehicleConfig.vin,
 public_key=unhex(VehicleConfig.public_key_hex),clock=clock,log=log,
 park_clock=tick_ms and clock or os.time,
 on_session=function(connected,reason)
  next_screen_check,screen_warning=now+2,false
  if not connected then animate_speed(nil)end
  local transport=link.get_transport()
  if transport then
   local ok,err=pcall(transport.keep_screen_on,connected)
   if not ok then
    checkpoint('常亮请求失败：'..tostring(err))
    return
   end
  end
  log(connected and '车辆会话已建立，申请常亮' or '释放常亮：'..tostring(reason or '会话结束'))
 end}
local protect
local function render()
 if not alive or close_pending or not view then return end
 if page=='log' then view.update(log_snapshot,page);return end
 local snapshot=fatal and {ble_state='error'} or controller.snapshot()
 if page=='dashboard' and snapshot.ble_state=='connected' then
  snapshot.speed_kmh=animate_speed(snapshot.speed_kmh,now)
 else
  animate_speed(nil)
 end
 snapshot.band_battery=band_battery
 view.update(snapshot,page)
end
local function show_error(err)
 checkpoint('表盘错误：'..tostring(err):sub(1,256));fatal=true
 if controller then pcall(controller.disconnect)elseif link then pcall(link.disconnect)end
 render()
end
local function finish_work()
 busy=false
 if close_pending then close();return end
 sync_visibility()
end
protect=function(callback)
 if not alive or busy then return end
 busy=true
 local ok,err=pcall(function()callback();render()end)
 if not ok then show_error(err)end
 finish_work()
end
view=Display.new(lvgl,Dashboard,{
 landscape=true,
 on_ble=function()protect(function()page='connection'end)end,
 on_back=function()protect(function()page='dashboard'end)end,
 on_open_log=function()protect(function()
  log_snapshot={pages=Dashboard.log_pages(read_log()),index=1};page='log'
 end)end,
 on_log_back=function()protect(function()page='connection';log_snapshot=nil end)end,
 on_log_newer=function()protect(function()
  log_snapshot.index=math.max(1,log_snapshot.index-1)
 end)end,
 on_log_older=function()protect(function()
  log_snapshot.index=math.min(#log_snapshot.pages,log_snapshot.index+1)
 end)end,
 on_connection_action=function(action)protect(function()
  fatal=false
  if action=='disconnect' then controller.disconnect();return end
  local ok,err=controller.click();if not ok and err then log(err)end
 end)end,
 on_long_press=function()protect(function()fatal=false;controller.disconnect()end)end,
})
local function update()
 if not alive or not active or busy then return end
 busy=true
 if tick_ms then
  local tick=tick_ms()
  now=now+((tick-last_tick)&0xffffffff)/1000
  last_tick=tick
 else
  now=now+0.05
 end
 local ok,err=pcall(function()
  link.tick()
  if not fatal then controller.tick();check_screen()end
  if now>=next_checkpoint then
   next_checkpoint=now+60
   checkpoint('表盘运行中，连接 '..tostring(controller.link_state)..'，会话 '..tostring(controller.phase))
  end
  if page~='log' then render()end
 end)
 if not ok then show_error(err)end
 finish_work()
end
close=function()
 if not alive then return end
 if busy then close_pending=true;return end
 alive=false;active=false
 checkpoint('表盘正常退出')
 if timer then local owner=timer;timer=nil;owner:delete()end
 if controller then pcall(controller.disconnect)elseif link then pcall(link.disconnect)end
 if view then view.close()end
end
sync_visibility=function()
 if not alive or busy then return end
 while alive and not close_pending and active~=(screen_on and visible) do
  busy=true
  active=screen_on and visible
  if not active then
   animate_speed(nil)
   if timer then timer:pause()end
   pcall(link.suspend)
  else
   pcall(link.resume)
   if parked_screen_off and controller.parked then
    parked_screen_off=false
    controller.connect()
   end
   if timer then timer:resume()end
  end
  busy=false
 end
 if close_pending then close()end
end
if lvgl.EVENT.DELETE then view.root:onevent(lvgl.EVENT.DELETE,close)end
if lvgl.EVENT.SCREEN_UNLOADED and lvgl.EVENT.SCREEN_LOADED then
 view.root:onevent(lvgl.EVENT.SCREEN_UNLOADED,function()visible=false;sync_visibility()end)
 view.root:onevent(lvgl.EVENT.SCREEN_LOADED,function()visible=true;sync_visibility()end)
end
function ScreenStateChangedCB(previous,current,reason)
 local next_screen_on=current=='ON'
 if screen_on~=next_screen_on then
  checkpoint(next_screen_on and '屏幕亮起' or ('屏幕熄灭 '..controller.phase..' 原因 '..tostring(reason)))
  if not next_screen_on then parked_screen_off=controller.parked end
  screen_on=next_screen_on
 end
 sync_visibility()
end
if dataman and type(dataman.subscribe)=='function' then
 local ok,err=pcall(dataman.subscribe,'systemStatusBattery',view.root,function(_,value)
  band_battery=nil
  if type(value)=='number' and value>=0 and value<=100*256 then
   band_battery=value//256
  end
 end)
 if not ok then log('手环电量订阅失败：'..tostring(err))end
end
local uptime_file=io.open('/proc/uptime','r')
local uptime
if uptime_file then uptime=uptime_file:read('*n');uptime_file:close()end
checkpoint('表盘启动'..(uptime and string.format('，系统运行 %.0f 秒',uptime) or ''))
timer=lvgl.Timer{period=50,repeat_count=-1,cb=update}
render()
protect(function()controller.connect()end)
