-- Pure Tesla portrait dashboard and connection models. No firmware, clock, or GUI dependencies.
local M={WIDTH=212,HEIGHT=520,PHYSICAL_WIDTH=212,PHYSICAL_HEIGHT=520,
 DEFAULT_MAX_AGE_MS=5000,LOW_SOC=20,POWER_MAX_KW=300}

M.colors={
 background=0x000000,text=0xf2f4f8,muted=0xa0a8b3,track=0x25292d,
 soc=0x55e6a5,soc_low=0xffb74d,power_positive=0xffffff,power_negative=0x55e6a5,
 ble_connected=0x55e6a5,ble_connecting=0xffb74d,
 ble_disconnected=0xa0a8b3,ble_error=0xff5252,
}

-- Eight pixels inside the physical 212 x 520 capsule. Rectangles are checked
-- by their bounding-box corners against this vertical 98 px-radius capsule.
M.safe_area={shape='capsule',inset=8,radius=98,center_x=106,
 top_center_y=106,bottom_center_y=414}

local C=M.colors
local BLE={
 connected={text='已连接',color=C.ble_connected},
 connecting={text='连接中',color=C.ble_connecting},
 disconnected={text='未连接',color=C.ble_disconnected},
 error={text='错误',color=C.ble_error},
}

local function finite(value)
 return type(value)=='number' and value==value and value~=math.huge and value~=-math.huge
end

local function nonnegative(value)
 if finite(value) and value>=0 then return value end
 return nil
end

-- A snapshot without timing metadata is validated but not aged. To enforce
-- freshness, pass layout(state, now_ms) (or state.now_ms) together with
-- state.updated_at_ms. state.max_age_ms is optional. Incomplete/invalid timing,
-- future timestamps, and snapshots older than the limit invalidate every field.
function M.normalize(input,now_ms)
 local out={}
 if type(input)~='table' then return out end
 if now_ms==nil then now_ms=input.now_ms end
 local stamp=input.updated_at_ms
 if now_ms~=nil or stamp~=nil then
  local max_age=input.max_age_ms
  if max_age==nil then max_age=M.DEFAULT_MAX_AGE_MS end
  if not finite(now_ms) or not finite(stamp) or not finite(max_age) or max_age<0 then return out end
  local age=now_ms-stamp
  if age<0 or age>max_age then return out end
 end
 out.speed_kmh=nonnegative(input.speed_kmh)
 out.power_kw=finite(input.power_kw) and input.power_kw or nil
 local battery=nonnegative(input.band_battery)
 if battery and battery<=100 then out.band_battery=battery end
 out.range_km=nonnegative(input.range_km)
 out.inside_c=finite(input.inside_c) and input.inside_c or nil
 out.outside_c=finite(input.outside_c) and input.outside_c or nil
 local soc=nonnegative(input.soc)
 if soc and soc<=100 then out.soc=soc end
 if type(input.ble_state)=='string' and BLE[input.ble_state] then out.ble_state=input.ble_state end
 return out
end

function M.in_safe_area(x,y)
 if not finite(x) or not finite(y) then return false end
 local center_y=math.max(M.safe_area.top_center_y,math.min(M.safe_area.bottom_center_y,y))
 local dx,dy=x-M.safe_area.center_x,y-center_y
 return dx*dx+dy*dy<=M.safe_area.radius*M.safe_area.radius
end

function M.rect_in_safe_area(rect)
 if type(rect)~='table' or not finite(rect.x) or not finite(rect.y) or
  not finite(rect.w) or not finite(rect.h) or rect.w<0 or rect.h<0 then return false end
 local right,bottom=rect.x+rect.w,rect.y+rect.h
 return M.in_safe_area(rect.x,rect.y) and M.in_safe_area(right,rect.y) and
  M.in_safe_area(rect.x,bottom) and M.in_safe_area(right,bottom)
end

-- Display only. Retarget from the last frame without queuing old samples.
function M.speed_transition()
 local shown,origin,target,started
 return function(value,now)
  value=nonnegative(value)
  if not value or value<0.5 or not shown or math.abs(value-shown)<=1 then
   shown,target=value,nil
   return value
  end
  if value~=target then
   origin,target,started=shown,value,now
  end
  -- Advance immediately, then finish over the next two 50 ms ticks.
  local progress=0.4+6*(now-started)
  if progress>=1 then shown=target
  else shown=origin+(target-origin)*progress end
  return shown
 end
end

local function integer_text(value)
 return string.format('%.0f',value)
end

local function power_text(value)
 if value==nil then return '--' end
 if value==0 then return '0 kW' end
 local text=string.format('%.1f',value):gsub('%.0$','')
 if value>0 then text='+'..text end
 return text..' kW'
end

local function helpers(primitives)
 local function rect(id,x,y,w,h,color,radius)
  primitives[#primitives+1]={id=id,type='rect',x=x,y=y,w=w,h=h,color=color,radius=radius or 0}
 end
 local function text(id,value,x,y,w,h,font_size,color)
  primitives[#primitives+1]={id=id,type='text',text=value,x=x,y=y,w=w,h=h,
   font_size=font_size,color=color,align='center'}
 end
 return rect,text
end

-- Native portrait layout: every string is horizontal and every coordinate is a
-- physical screen coordinate. No landscape canvas or coordinate transform remains.
function M.layout(input,now_ms)
 local state=M.normalize(input,now_ms)
 local primitives={}
 local rect,text=helpers(primitives)

 rect('ble_background',20,60,172,52,C.track,18)
 text('ble_label','BLE',56,64,100,18,14,C.muted)
 local ble=state.ble_state and BLE[state.ble_state]
 text('ble',ble and ble.text or '--',36,84,140,24,18,ble and ble.color or C.ble_disconnected)

 text('soc_label','SOC',30,122,52,18,14,C.muted)
 local soc_color=C.muted
 if state.soc~=nil then soc_color=state.soc<=M.LOW_SOC and C.soc_low or C.soc end
 text('soc',state.soc~=nil and integer_text(state.soc)..'%' or '--',112,118,70,26,20,soc_color)
 rect('soc_track',30,148,152,8,C.track,4)
 if state.soc~=nil and state.soc>0 then
  local width=math.max(1,math.floor(152*state.soc/100+0.5))
  rect('soc_fill',30,148,width,8,soc_color,4)
 end

 text('speed',state.speed_kmh~=nil and integer_text(state.speed_kmh) or '--',
  16,168,180,70,64,state.speed_kmh~=nil and C.text or C.muted)
 text('speed_unit','km/h',56,240,100,20,14,C.muted)

 local power_color=C.muted
 if state.power_kw~=nil then power_color=state.power_kw<0 and C.power_negative or C.power_positive end
 text('power',power_text(state.power_kw),32,268,148,26,20,power_color)
 rect('power_track',30,302,152,8,C.track,4)
 if state.power_kw~=nil and state.power_kw~=0 then
  local width=math.max(1,math.floor(76*math.min(math.abs(state.power_kw)/M.POWER_MAX_KW,1)+0.5))
  if state.power_kw>0 then rect('power_fill',106,302,width,8,C.power_positive,4)
  else rect('power_fill',106-width,302,width,8,C.power_negative,4) end
 end
 rect('power_center',104,296,4,20,C.text,2)

 text('range_label','续航',56,332,100,18,14,C.muted)
 text('range',state.range_km~=nil and integer_text(state.range_km)..' km' or '--',
  38,352,136,30,24,state.range_km~=nil and C.text or C.muted)

 text('inside_label','车内',26,406,76,18,14,C.muted)
 text('inside_temp',state.inside_c~=nil and integer_text(state.inside_c)..'°C' or '--',
  26,430,76,40,22,state.inside_c~=nil and C.text or C.muted)
 text('outside_label','车外',110,406,76,18,14,C.muted)
 text('outside_temp',state.outside_c~=nil and integer_text(state.outside_c)..'°C' or '--',
  110,430,76,40,22,state.outside_c~=nil and C.text or C.muted)

 return {width=M.WIDTH,height=M.HEIGHT,background=C.background,safe_area=M.safe_area,
  state=state,primitives=primitives,touch_regions={
   ble={x=20,y=60,w=172,h=52,events={'click','long_press'}},
  }}
end

local function present_string(value)
 return type(value)=='string' and value~=''
end

local function next_character(text,index)
 local byte=text:byte(index)
 if not byte then return nil,index end
 local length=1
 if byte>=0xf0 and byte<=0xf4 then length=4
 elseif byte>=0xe0 and byte<=0xef then length=3
 elseif byte>=0xc2 and byte<=0xdf then length=2 end
 if index+length-1>#text then length=1 end
 return text:sub(index,index+length-1),index+length
end

local function character_width(character,font_size)
 local byte=character:byte()
 if byte>=128 then return font_size end
 if character:match('[MW@]') then return font_size end
 if character:match('%s') then return font_size*0.4 end
 return font_size*0.65
end

-- Conservative character wrapping keeps both LVGL and Pillow text inside their
-- assigned boxes. Long diagnostics are bounded to the available page height.
local function wrapped_text(value,font_size,width,max_lines)
 local value=value:gsub('%s+',' ')
 local lines={{}};local widths={0};local line=1;local truncated=false;local index=1
 while true do
  local character,next_index=next_character(value,index)
  if not character then break end
  index=next_index
  local width_used=character_width(character,font_size)
  if widths[line]>0 and widths[line]+width_used>width then
   if line==max_lines then truncated=true;break end
   line=line+1;lines[line]={};widths[line]=0
  end
  lines[line][#lines[line]+1]=character
  widths[line]=widths[line]+width_used
 end
 if truncated then
  while #lines[line]>0 and widths[line]+font_size>width do
   local removed=table.remove(lines[line])
   widths[line]=widths[line]-character_width(removed,font_size)
  end
  lines[line][#lines[line]+1]='…'
 end
 local result={}
 for index=1,#lines do result[index]=table.concat(lines[index]) end
 return table.concat(result,'\n'),#lines
end

-- Connection state is informational only: no scan results, RSSI, or vehicle
-- identity is invented. Actions are derived solely from the supplied BLE state.
function M.connection_layout(snapshot)
 if type(snapshot)~='table' then snapshot={} end
 local connection=type(snapshot.connection)=='table' and snapshot.connection or {}
 local state=type(snapshot.ble_state)=='string' and BLE[snapshot.ble_state] and snapshot.ble_state or nil
 local ble=state and BLE[state]
 local action=(state=='connected' or state=='connecting') and 'disconnect' or 'connect'
 local action_text=state=='connected' and '断开连接' or state=='connecting' and '取消连接'
  or state=='error' and '重新连接' or '连接车辆'
 local primitives={}
 local rect,text=helpers(primitives)

 text('back','返回',18,64,44,44,16,C.text)
 text('title','车辆连接',68,72,76,28,18,C.text)
 text('open_log','日志',148,66,44,44,16,C.text)
 text('connection_state',ble and ble.text or '--',36,116,140,32,26,
  ble and ble.color or C.ble_disconnected)

 local target=type(connection.target)=='table' and connection.target or nil
 local target_name=target and (present_string(target.name) and target.name or '--') or '未识别车辆'
 text('target_name',wrapped_text(target_name,18,164,1),24,156,164,24,18,C.text)
 if target then
  local address=present_string(target.address) and target.address or '--'
  text('target_address',wrapped_text(address,13,164,1),24,182,164,20,13,C.muted)
 end

 local phase=present_string(connection.phase) and connection.phase or '--'
 local link_state=present_string(connection.link_state) and connection.link_state or '--'
 text('phase',wrapped_text('认证：'..phase,13,172,1),20,214,172,20,13,C.muted)
 text('link_state',wrapped_text('Link：'..link_state,13,172,1),20,238,172,20,13,C.muted)

 if present_string(connection.message) then
  local message,lines=wrapped_text('状态：'..connection.message,14,164,2)
  text('message',message,24,266,164,lines*18+4,14,C.text)
 end
 if present_string(connection.error) then
  local diagnostic,lines=wrapped_text('错误：'..connection.error,14,164,4)
  text('error',diagnostic,24,312,164,lines*18+4,14,C.ble_error)
 end

 local retry_remaining
 if finite(connection.retry_at) and finite(connection.now) then
  retry_remaining=math.max(0,math.ceil(connection.retry_at-connection.now))
  text('retry','重连倒计时 '..retry_remaining..' s',24,396,164,20,14,C.ble_connecting)
 end
 rect('action_background',34,432,144,44,C.track,18)
 text('action',action_text,34,432,144,44,18,state=='error' and C.ble_error or C.text)

 return {width=M.WIDTH,height=M.HEIGHT,background=C.background,safe_area=M.safe_area,
  ble_state=state,action=action,retry_remaining=retry_remaining,primitives=primitives,
  touch_regions={
   back={x=18,y=64,w=44,h=44,events={'click'}},
   open_log={x=148,y=66,w=44,h=44,events={'click'}},
   action={x=34,y=432,w=144,h=44,events={'click'},action=action},
  }}
end

local LOG_LINES_PER_PAGE=16

function M.log_pages(content)
 local lines={}
 for entry in content:gmatch('[^\r\n]+')do
  local wrapped=wrapped_text(entry,13,160,48)
  for line in wrapped:gmatch('[^\n]+')do lines[#lines+1]=line end
 end
 local pages={}
 for last=#lines,1,-LOG_LINES_PER_PAGE do
  pages[#pages+1]=table.concat(lines,'\n',math.max(1,last-LOG_LINES_PER_PAGE+1),last)
 end
 if #pages==0 then pages[1]='暂无日志' end
 return pages
end

function M.log_layout(snapshot)
 local pages=snapshot.pages or {'暂无日志'}
 local index=snapshot.index or 1
 local primitives={}
 local _,text=helpers(primitives)
 text('log_back','返回',18,64,44,44,16,C.text)
 text('log_index',string.format('%d / %d',index,#pages),75,72,62,28,16,C.muted)
 text('log_body',pages[index],26,118,160,304,13,C.text)
 text('log_newer','较新',28,428,64,44,16,index>1 and C.text or C.muted)
 text('log_older','较早',120,428,64,44,16,index<#pages and C.text or C.muted)
 return {width=M.WIDTH,height=M.HEIGHT,background=C.background,primitives=primitives,touch_regions={
  log_back={x=18,y=64,w=44,h=44},
  log_newer={x=28,y=428,w=64,h=44},
  log_older={x=120,y=428,w=64,h=44},
 }}
end

-- Sideways layouts use 520 x 212 logical coordinates. The renderer maps
-- these to the unchanged 212 x 520 device surface.
local landscape_dashboard={
 soc_track={108,16,304,4},
 speed={154,24,212,132},speed_unit={210,157,100,22},
 power_track={108,194,304,4},power_center={259,191,2,10},
 range_label={388,96,56,19},range={367,116,98,34},
 inside_label={70,60,84,18},inside_temp={70,79,84,31},
 outside_label={70,112,84,18},outside_temp={70,131,84,31},
}
local hidden_landscape_dashboard={ble_background=true,ble_label=true,ble=true,soc_label=true,soc=true,power=true}
local band_status={x=388,y=48,w=56,h=44}
local landscape_connection={
 back={43,69,54,44},title={198,16,124,26},open_log={422,68,54,44},
 connection_state={96,20,100,30},target_name={96,58,154,26},
 target_address={96,85,154,20},phase={96,111,154,20},link_state={96,135,154,20},
 message={260,36,164,40},error={260,80,164,76},retry={96,158,154,20},
 action_background={300,158,112,44},action={300,158,112,44},
}

local function horizontal_rect(rect,position)
 rect.x,rect.y,rect.w,rect.h=table.unpack(position)
end

function M.landscape(page,layout)
 if page=='log' then
  local positions={log_back={43,70,54,44},log_index={219,14,82,24},
   log_body={99,62,160,136},log_newer={146,10,64,44},log_older={310,10,64,44}}
  local continuation
  for _,element in ipairs(layout.primitives)do
   horizontal_rect(element,positions[element.id])
   if element.id=='log_body' then
    local lines={}
    for line in element.text:gmatch('[^\n]+')do lines[#lines+1]=line end
    element.text=table.concat(lines,'\n',1,math.min(8,#lines))
    continuation={id='log_continued',type='text',
     text=table.concat(lines,'\n',9),x=261,y=62,w=160,h=136,
     font_size=13,color=C.text,align='left'}
   end
  end
  layout.primitives[#layout.primitives+1]=continuation
  for name,region in pairs(layout.touch_regions)do horizontal_rect(region,positions[name])end
 else
  local dashboard=page=='dashboard'
  local positions=dashboard and landscape_dashboard or landscape_connection
  if dashboard then
   local visible={}
   for _,element in ipairs(layout.primitives)do
    if not hidden_landscape_dashboard[element.id] then visible[#visible+1]=element end
   end
   layout.primitives=visible
  end
  for _,element in ipairs(layout.primitives)do
   local position=positions[element.id]
   if position then
    horizontal_rect(element,position)
   elseif element.id=='soc_fill' then
    horizontal_rect(element,{108,16,math.max(1,math.floor(304*layout.state.soc/100+0.5)),4})
    element.radius=2
   elseif element.id=='power_fill' then
    local width=math.max(1,math.floor(152*math.min(math.abs(layout.state.power_kw)/M.POWER_MAX_KW,1)+0.5))
    horizontal_rect(element,{layout.state.power_kw>0 and 260 or 260-width,194,width,4})
    element.radius=2
   end
  end
  if dashboard then
   local state=layout.state
   for _,element in ipairs(layout.primitives)do
    if element.id=='speed' then
     element.font_size=108
    elseif element.id=='range_label' then element.text='剩余续航'
    elseif element.id=='range' then
     element.text=state.range_km~=nil and integer_text(state.range_km) or '--'
     element.font_size=28
    elseif element.id=='inside_label' or element.id=='outside_label' then
     element.align='left'
    elseif element.id=='inside_temp' or element.id=='outside_temp' then
     element.align='left'
     element.text=element.text:gsub('°C','°')
     element.font_size=26
    end
   end
   local rect,text=helpers(layout.primitives)
   text('range_unit','km',387,151,58,18,14,C.muted)
   local dot_color=state.ble_state=='connected' and C.ble_connected
    or state.ble_state=='connecting' and C.ble_connecting or C.ble_error
   rect('ble_dot',band_status.x,66,8,8,dot_color,4)
   local bars=state.band_battery and math.ceil(state.band_battery/20) or 0
   local battery_color=bars>=4 and C.soc or bars>=2 and C.ble_connecting or C.ble_error
   for i=1,5 do
    rect('band_battery_'..i,402+(i-1)*9,63,6,14,i<=bars and battery_color or C.track,2)
   end
   local region=layout.touch_regions.ble
   region.x,region.y,region.w,region.h=band_status.x,band_status.y,band_status.w,band_status.h
  else
   for name,region in pairs(layout.touch_regions)do horizontal_rect(region,positions[name])end
  end
 end
 return layout
end

function M.screen_rect(rect)
 return {x=M.PHYSICAL_WIDTH-rect.y-rect.h,y=rect.x,w=rect.h,h=rect.w}
end

return M
