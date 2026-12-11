-- Native portrait LVGL renderer. One stable root owns pooled pages; refresh
-- updates properties and visibility only and never allocates LVGL objects.
local M={}
local function require_state(value,message)if not value then error(message,0)end return value end

function M.new(lvgl,Dashboard,handlers)
 handlers=handlers or {}
 local sideways=handlers.landscape==true
 require_state(lvgl and lvgl.Object and lvgl.Label,'LVGL object API is unavailable')
 local root=lvgl.Object(nil,{w=Dashboard.WIDTH,h=Dashboard.HEIGHT,
  bg_color=Dashboard.colors.background,bg_opa=lvgl.OPA(100),border_width=0,pad_all=0})
 root:clear_flag(lvgl.FLAG.SCROLLABLE)
 local view={root=root,closed=false,pages={},pools={},touch={},page_layouts={}}
 local fonts={}
 local function font(size)
  if not fonts[size] then fonts[size]=lvgl.Font('MiSans-Regular',size)end
  return fonts[size]
 end
 local function place(object,rect)
  if sideways then
   local screen=Dashboard.screen_rect(rect)
   if rect.type=='text' then
    local px,py=rect.w//2,rect.h//2
    object:set{w=rect.w,h=rect.h,align={type=lvgl.ALIGN.TOP_LEFT,
     x_ofs=screen.x+rect.h-px-py,y_ofs=screen.y+px-py},
     transform_pivot_x=px,transform_pivot_y=py,transform_angle=900}
    return
   end
   rect=screen
  end
  object:set{w=rect.w,h=rect.h,align={type=lvgl.ALIGN.TOP_LEFT,x_ofs=rect.x,y_ofs=rect.y}}
 end
 local function page_container()
  local page=lvgl.Object(root,{w=Dashboard.WIDTH,h=Dashboard.HEIGHT,
   bg_opa=lvgl.OPA(0),border_width=0,pad_all=0})
  page:clear_flag(lvgl.FLAG.SCROLLABLE)
  return page
 end
 -- Page containers exist for the whole view lifetime; page changes never replace root.
 view.pages.dashboard=page_container()
 view.pages.connection=page_container()
 view.pages.log=page_container()

 local function create_pool(name,initial)
  if sideways then initial=Dashboard.landscape(name,initial)end
  local parent=view.pages[name]
  local objects={}
  for _,primitive in ipairs(initial.primitives)do
   local object
   if primitive.type=='rect' then
    object=lvgl.Object(parent,{bg_opa=lvgl.OPA(100),border_width=0,pad_all=0})
    object:clear_flag(lvgl.FLAG.SCROLLABLE)
   else
    object=lvgl.Label(parent,{text_align=2})
   end
   objects[primitive.id]=object
  end
  view.pools[name]=objects
 end

 local dashboard_initial=Dashboard.layout{speed_kmh=0,power_kw=1,soc=100,range_km=0,
  inside_c=0,outside_c=0,ble_state='connected'}
 local connection_initial=Dashboard.connection_layout{ble_state='error',connection={
  phase='authenticating',link_state='failed',message='status',error='error',retry_at=1,now=0,
  target={name='vehicle',address='address'}}}
 create_pool('dashboard',dashboard_initial)
 create_pool('connection',connection_initial)
 local log_initial=Dashboard.log_layout{}
 create_pool('log',Dashboard.log_layout{})

 local page_touches={dashboard={},connection={},log={}}
 local function touch_object(page,name,region)
  local touch=lvgl.Object(view.pages[page],{bg_opa=lvgl.OPA(0),border_width=0,pad_all=0})
  touch:clear_flag(lvgl.FLAG.SCROLLABLE);touch:add_flag(lvgl.FLAG.CLICKABLE)
  place(touch,region)
  page_touches[page][name]=touch
  view.touch[name]=touch
  return touch
 end
 local ble=touch_object('dashboard','ble',dashboard_initial.touch_regions.ble)
 if handlers.on_ble then ble:onevent(lvgl.EVENT.CLICKED,handlers.on_ble)end
 if handlers.on_long_press and lvgl.EVENT.LONG_PRESSED then
  ble:onevent(lvgl.EVENT.LONG_PRESSED,handlers.on_long_press)
 end
 local back=touch_object('connection','back',connection_initial.touch_regions.back)
 if handlers.on_back then back:onevent(lvgl.EVENT.CLICKED,handlers.on_back)end
 local action=touch_object('connection','action',connection_initial.touch_regions.action)
 if handlers.on_connection_action then
  action:onevent(lvgl.EVENT.CLICKED,function()
   local layout=view.page_layouts.connection
   if layout then handlers.on_connection_action(layout.action)end
  end)
 end

 local open_log=touch_object('connection','open_log',connection_initial.touch_regions.open_log)
 if handlers.on_open_log then open_log:onevent(lvgl.EVENT.CLICKED,handlers.on_open_log)end
 for _,name in ipairs({'log_back','log_newer','log_older'})do
  local button=touch_object('log',name,log_initial.touch_regions[name])
  local callback=handlers['on_'..name]
  if callback then button:onevent(lvgl.EVENT.CLICKED,callback)end
 end

 local painted={}
 local function bounds_changed(old,current)
  return not old or old.x~=current.x or old.y~=current.y or old.w~=current.w or old.h~=current.h
 end
 local function apply_layout(name,layout)
  local objects=view.pools[name]
  local previous=painted[name] or {}
  local present={}
  for _,primitive in ipairs(layout.primitives)do
   local id=primitive.id
   local old=previous[id]
   present[id]=primitive
   local object=assert(objects[id],id)
   if bounds_changed(old,primitive) then place(object,primitive)end
   if not old then object:clear_flag(lvgl.FLAG.HIDDEN)end
   if primitive.type=='rect' then
    if not old or old.color~=primitive.color or old.radius~=primitive.radius then
     object:set{bg_color=primitive.color,radius=primitive.radius}
    end
   elseif not old or old.text~=primitive.text or old.font_size~=primitive.font_size or old.color~=primitive.color or old.align~=primitive.align then
    object:set{text=primitive.text,text_font=font(primitive.font_size),
     text_color=primitive.color,text_align=(primitive.align=='left' or id=='log_body') and 0 or 2}
   end
  end
  for id,object in pairs(objects)do
   if not present[id] and (previous[id] or not painted[name]) then object:add_flag(lvgl.FLAG.HIDDEN)end
  end
  local previous_layout=view.page_layouts[name]
  for id,object in pairs(page_touches[name])do
   local region=layout.touch_regions[id]
   local old=previous_layout and previous_layout.touch_regions[id]
   if region then
    if bounds_changed(old,region) then place(object,region)end
    if not old then object:clear_flag(lvgl.FLAG.HIDDEN)end
   elseif old or not previous_layout then
    object:add_flag(lvgl.FLAG.HIDDEN)
   end
  end
  painted[name]=present
  view.page_layouts[name]=layout
 end

 function view.update(snapshot,page)
  if view.closed then return end
  page=page or 'dashboard'
  require_state(view.pages[page],'unknown dashboard page')
  local layout
  if page=='connection' then layout=Dashboard.connection_layout(snapshot)
  elseif page=='log' then layout=Dashboard.log_layout(snapshot)
  else layout=Dashboard.layout(snapshot)end
  if sideways then layout=Dashboard.landscape(page,layout)end
  apply_layout(page,layout)
  if view.page~=page then
   for name,object in pairs(view.pages)do
    if name==page then object:clear_flag(lvgl.FLAG.HIDDEN)else object:add_flag(lvgl.FLAG.HIDDEN)end
   end
  end
  view.page=page;view.layout=layout
 end

 function view.close()
  if view.closed then return end
  view.closed=true
  if root.delete then root:delete()end
 end
 if lvgl.EVENT.DELETE then
  root:onevent(lvgl.EVENT.DELETE,function()view.closed=true end)
 end
 view.update{}
 return view
end
return M
