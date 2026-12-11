#include "abi.h"
#include "o66_native.h"
#include "tesla/tesla.h"
#define MAGIC 0x36424c45u
#define VERSION 0x00010008u
#define COUNT 16u
#define LIMIT 514u
/* Shared layout is an explicit wire ABI; all mutable storage is owned Umem. */
typedef struct { uint32_t type,status,a,b,length,generation; uint8_t data[520]; } Event;
typedef struct { volatile uint32_t sequence; Event event; } Notification;
typedef struct {
 uint8_t name[32],address[6];
 volatile uint16_t tx,rx,first,last,alignment;
 volatile uint32_t configured,active,ready,phase,ticks,retry,error,attr;
 /* Advertisement samples skipped because the control FIFO was saturated.
    They are never fatal and are never counted as dropped control events. */
 volatile uint32_t scan_dropped;
 volatile uint32_t screen_requested,screen_wanted,screen_queued,screen_held;
 void *screen_session;
 volatile uint32_t frame_handle,frame_reply;
 uint8_t reserved[132];
} Background;
enum { ATT_ATTRIBUTE_NOT_FOUND=0x0a };
enum { BG_START=0,BG_READY=8,BG_TEARDOWN=11 };
typedef struct {
 o66_mailbox box;
 uint32_t magic,version,image_size,image_crc;
 volatile uint32_t status,error,request,ack,command,a,b,length;
 uint8_t data[516];
 volatile uint32_t heartbeat,closing,connected,scanning,head,tail,dropped,generation,ack_generation;
 volatile uint32_t ack_error;
 volatile uint32_t notify_head,notify_dropped,notify_lock;
 volatile uint32_t ui_suspended;
 uint32_t control_seq,control_handle,control_count,control_pos;
 volatile uint32_t control_waiting;
 uint32_t control_inflight_seq,control_inflight_handle;
 volatile uint32_t control_done,control_result;
 uint32_t control_ticks,control_armed,control_shutdown,control_stop;
 uint8_t control_frames[36],stop_frames[36];
 volatile uint32_t notify_tail;
 Background bg;
 Event events[COUNT];
 void *instance,*client,*scan;
 uint32_t thread, scan_cb[4], gatt_cb[13];
 volatile uint32_t event_lock;
 struct { uint8_t address[6]; uint16_t used; uint32_t hash; } seen[24];
 Notification notifications[COUNT];
} State;
_Static_assert(offsetof(State,heartbeat)==596,"heartbeat ABI");
_Static_assert(offsetof(State,events)==1024,"event ABI");
_Static_assert(sizeof(Event)==544,"event size");
_Static_assert(offsetof(State,notify_head)==636,"notification counters ABI");
_Static_assert(offsetof(State,ui_suspended)==648,"UI suspend ABI");
_Static_assert(offsetof(State,control_frames)==704,"control batch ABI");
_Static_assert(offsetof(State,notify_tail)==776,"notification consumer ABI");
_Static_assert(offsetof(State,bg)==780,"background ABI");
_Static_assert(sizeof(Background)==244,"background size ABI");
_Static_assert(offsetof(Background,configured)==48,"background configured ABI");
_Static_assert(offsetof(State,bg.configured)==828,"background configured offset");
_Static_assert(offsetof(State,bg.active)==832,"background active offset");
_Static_assert(offsetof(State,bg.ready)==836,"background ready offset");
_Static_assert(offsetof(State,bg.phase)==840,"background phase offset");
_Static_assert(offsetof(State,bg.ticks)==844,"background ticks offset");
_Static_assert(offsetof(State,bg.retry)==848,"background retry offset");
_Static_assert(offsetof(State,bg.error)==852,"background error offset");
_Static_assert(offsetof(State,bg.attr)==856,"background attribute offset");
_Static_assert(offsetof(Background,scan_dropped)==80,"background scan loss ABI");
_Static_assert(offsetof(State,bg.scan_dropped)==860,"background scan loss offset");
_Static_assert(offsetof(State,bg.screen_requested)==864,"screen request ABI");
_Static_assert(offsetof(State,notifications)==10104,"notification buffer ABI");
_Static_assert(sizeof(Notification)==548,"notification slot ABI");
_Static_assert(sizeof(State)==18872,"state size ABI");
extern State *ble_state(void);
static void copy(void *d,const void *s,uint32_t n) { uint8_t *a=d; const uint8_t *b=s; while(n--) *a++=*b++; }
static void zero(void *d,uint32_t n) { uint8_t *a=d;while(n--) *a++=0; }
void __aeabi_memclr4(void *d,uint32_t n) { zero(d,n); }
static uint32_t crc(const void *p,uint32_t n) {
 const uint8_t *b=p;uint32_t c=~0u;while(n--) {c^=*b++;for(int i=0;i<8;i++)c=(c>>1)^(0xedb88320u&-(c&1));}return ~c;
}
static uint32_t word(const void *p) {uint32_t v;copy(&v,p,4);return v;}
static int relocate(uint8_t *dest,const uint8_t *source,uint32_t n,uintptr_t base) {
 if(n<128)return -22;uint32_t count=word(source+n-4),start;
 if(word(source+n-8)!=0x314c4552u || count>(n-8)/4)return -22;
 start=n-8-count*4;if(start<128)return -22;
 for(uint32_t i=0;i<count;i++) {
  uint32_t offset=word(source+start+i*4),value;
  if(offset<8 || (offset&3) || offset+4>start)return -22;
  value=word(source+offset);if(value>=start)return -22;
  value+=(uint32_t)base;copy(dest+offset,&value,4);
 }
 return 0;
}
static uint32_t load(volatile uint32_t *p) { return __atomic_load_n(p,__ATOMIC_ACQUIRE); }
static void save(volatile uint32_t *p,uint32_t v) { __atomic_store_n(p,v,__ATOMIC_RELEASE); }
static uint16_t load16(volatile uint16_t *p) { return __atomic_load_n(p,__ATOMIC_ACQUIRE); }
static void save16(volatile uint16_t *p,uint16_t v) { __atomic_store_n(p,v,__ATOMIC_RELEASE); }
/* Callback producers never wait for a lock held by a preempted lower-priority task.
   Returns 0 when the queue is full or another producer holds the lock. */
static int event_push(uint32_t type,uint32_t status,uint32_t a,uint32_t b,const void *data,uint32_t n) {
 State *s=ble_state();
 if(__atomic_exchange_n(&s->event_lock,1,__ATOMIC_ACQUIRE))return 0;
 uint32_t h=load(&s->head),t=load(&s->tail);
 if(h-t>=COUNT || n>LIMIT) {save(&s->event_lock,0);return 0;}
 Event *e=&s->events[h%COUNT];e->type=type;e->status=status;e->a=a;e->b=b;e->length=n;e->generation=load(&s->generation);
 if(n)copy(e->data,data,n);save(&s->head,h+1);
 save(&s->event_lock,0);return 1;
}
/* Protocol events must never be lost: a skipped one invalidates the session.
   Advertisement samples are handled by on_scan and are only counted. */
static void event(uint32_t type,uint32_t status,uint32_t a,uint32_t b,const void *data,uint32_t n) {
 State *s=ble_state();
 if(load(&s->bg.active) && ((type>=1 && type<=9) || type==11))return;
 if(!event_push(type,status,a,b,data,n))__atomic_fetch_add(&s->dropped,1,__ATOMIC_RELAXED);
}
static void on_scan(void *cookie,const uint8_t *p) {
 (void)cookie;State *s=ble_state();if(load(&s->scanning)!=2 || load(&s->closing))return;
 if(load(&s->ui_suspended) || load(&s->bg.active))return;
 /* Address[6], address type, signed RSSI, advertising type, PHY, data length, AD bytes. */
 uint32_t n=11u+p[10],hash=crc(p+8,n-8);int slot=-1;
 for(int i=0;i<24;i++) {
  if(!s->seen[i].used) {if(slot<0)slot=i;continue;}
  int same=1;for(int j=0;j<6;j++)if(s->seen[i].address[j]!=p[j])same=0;
  if(same) {if(s->seen[i].hash==hash)return;slot=i;break;}
 }
 if(slot<0)return;
 if(event_push(1,0,0,0,p,n)) {
  copy(s->seen[slot].address,p,6);s->seen[slot].hash=hash;s->seen[slot].used=1;return;
 }
 /* A saturated queue must not fail the session. Forget every dedupe entry so
    the next advertisement is emitted again, including the target vehicle. */
 __atomic_fetch_add(&s->bg.scan_dropped,1,__ATOMIC_RELAXED);
 zero(s->seen,sizeof(s->seen));
}
static void on_scan_started(void *cookie,uint8_t status) {
 State *s=ble_state();(void)cookie;save(&s->scanning,status?0:2);event(2,status,0,0,0,0);

}
static void on_scan_stopped(void *cookie) {
 State *s=ble_state();(void)cookie;save(&s->scanning,0);event(3,0,0,0,0,0);
 /* Firmware frees this cookie AFTER this callback (0x0c4c8388). */
}
static void on_connected(void *c,const uint8_t *address) {
 (void)c;save(&ble_state()->connected,2);event(4,0,0,0,address,6);
}
static void on_disconnected(void *c,const uint8_t *address) {
 State *s=ble_state();(void)c;save(&s->connected,0);save(&s->bg.ready,0);event(5,0,0,0,address,6);
}
static void on_discovered(void *c,uint8_t status,const uint8_t *uuid,uint16_t first,uint16_t last) {
 (void)c;
 event(6,status,first,last,uuid,uuid?20:0);
}
static void on_read(void *c,uint8_t status,uint16_t handle,const void *data,uint16_t length) {
 (void)c;event(7,status,handle,0,data,length);
}
static void on_write(void *c,uint8_t status,uint16_t handle) {
 (void)c;State *s=ble_state();
 if(handle && handle==load(&s->bg.frame_handle)) {
  save(&s->bg.frame_reply,(uint32_t)status+1);return;
 }
 event(8,status,handle,0,0,0);
 if(load(&s->control_waiting) && handle==s->control_inflight_handle) {
  save(&s->control_result,status);save(&s->control_done,1);
 }
}
static void on_subscribed(void *c,uint8_t status,uint16_t handle,uint8_t enabled) {
 State *s=ble_state();(void)c;
 if(!load(&s->bg.active) && !status) {
  if(enabled) {save16(&s->bg.rx,handle);if(load16(&s->bg.tx))save(&s->bg.ready,1);}
  else if(handle==load16(&s->bg.rx)) {save16(&s->bg.rx,0);save(&s->bg.ready,0);}
 }
 event(9,status,handle,enabled,0,0);
}
static void on_notify(void *c,uint16_t handle,const void *data,uint16_t length) {
 (void)c;State *s=ble_state();if(load(&s->bg.active))return;
 /* Notifications are a lossless-or-error SPSC stream. Never overwrite an
    unconsumed slot: a missing Tesla GCM fragment invalidates the whole message.
    Lua publishes notify_tail only after a sequence-checked complete read. */
 if(length>LIMIT) {__atomic_fetch_add(&s->notify_dropped,1,__ATOMIC_RELAXED);return;}
 if(__atomic_exchange_n(&s->notify_lock,1,__ATOMIC_ACQUIRE)) {
  __atomic_fetch_add(&s->notify_dropped,1,__ATOMIC_RELAXED);return;
 }
 uint32_t h=load(&s->notify_head),t=load(&s->notify_tail),seq=(h+1)*2;
 if(h-t>=COUNT) {
  __atomic_fetch_add(&s->notify_dropped,1,__ATOMIC_RELAXED);
  save(&s->notify_lock,0);return;
 }
 Notification *slot=&s->notifications[h%COUNT];
 /* Full barrier after marking busy, before changing any payload word. */
 __atomic_store_n(&slot->sequence,seq|1,__ATOMIC_SEQ_CST);
 Event *e=&slot->event;
 e->type=10;e->status=0;e->a=handle;e->b=0;e->length=length;e->generation=load(&s->generation);
 if(length)copy(e->data,data,length);
 save(&slot->sequence,seq);save(&s->notify_head,h+1);save(&s->notify_lock,0);
}
static int start_scan(State *s) {
 if(load(&s->scanning)||load(&s->connected))return -16;
 /* mode=1, legacy=true, active=true, PHY selector=0. Filter disabled. */
 uint8_t params[8]={1,0,0,0,1,1,0,0},filter[16]={0};
 zero(s->seen,sizeof(s->seen));save(&s->scanning,1);
 void *p=scan_start(s->instance,params,filter,s->scan_cb);
 if(!p) {save(&s->scanning,0);return -5;}
 s->scan=p;return 0;
}
static int stop_scan(State *s) {
 if(load(&s->scanning)!=2)return 0;
 save(&s->scanning,3);int rc=scan_stop(s->instance,s->scan);
 if(rc)save(&s->scanning,2);return rc;
}
static int close_link(State *s) {
 int rc=stop_scan(s);uint32_t c=load(&s->connected);
 if(c==1 || c==2) {save(&s->connected,3);int r=client_disconnect(s->client);if(r)save(&s->connected,c);if(!rc)rc=r;}
 return rc;
}
static void bg_clear_gatt(State *s) {
 save16(&s->bg.tx,0);save16(&s->bg.rx,0);save16(&s->bg.first,0);save16(&s->bg.last,0);
 save(&s->bg.attr,0);zero(s->bg.address,sizeof(s->bg.address));
}
static void background_tick(State *s,uint32_t suspended) {
 if(!load(&s->bg.configured))return;
 if(!suspended && !load(&s->bg.active))return;
 if(suspended && !load(&s->closing))save(&s->bg.active,1);
 if(!load(&s->closing) && load(&s->connected)==2 && load(&s->bg.ready) &&
    load16(&s->bg.tx) && load16(&s->bg.rx)) {
  save(&s->bg.phase,suspended?BG_READY:BG_START);
  if(!suspended)save(&s->bg.active,0);
  return;
 }

 /* Preserve an established link only. Stop an in-flight foreground scan or
    connection and leave discovery/reconnection to Lua after wake. */
 save(&s->bg.ready,0);bg_clear_gatt(s);
 if(!load(&s->closing)) {
  int rc=close_link(s);
  if(rc)save(&s->bg.error,(uint32_t)rc);
 }
 uint32_t idle=!load(&s->scanning) && !load(&s->connected);
 save(&s->bg.phase,idle?BG_START:BG_TEARDOWN);
 if(idle && (!suspended || load(&s->closing)))save(&s->bg.active,0);
}
static void control_finish(State *s,int rc) {
 event(12,(uint32_t)rc,s->control_handle,s->control_seq,0,0);
 if((!rc && s->control_stop) || s->control_shutdown)s->control_armed=0;
 if(rc)save(&s->error,(uint32_t)rc);
 s->control_count=0;
}
static void control_begin(State *s,uint32_t seq,uint32_t handle,const uint8_t *frames,uint32_t count,uint32_t stop) {
 if(s->control_count)event(12,(uint32_t)-125,s->control_handle,s->control_seq,0,0);
 s->control_seq=seq;s->control_handle=handle;s->control_pos=0;s->control_count=count;s->control_stop=stop;
 copy(s->control_frames,frames,count*12);
 /* An earlier write may still be on air. Its callback is consumed before the
    replacement starts; its sequence cannot complete the replacement batch. */
}
static void control_tick(State *s) {
 if(load(&s->connected)!=2) {
  if(s->control_count)control_finish(s,-107);
  save(&s->control_waiting,0);save(&s->control_done,0);s->control_armed=0;s->control_shutdown=0;return;
 }
 if(load(&s->control_waiting)) {
  if(!load(&s->control_done)) {
   if(++s->control_ticks<150)return;
   control_finish(s,-110);s->control_armed=0;save(&s->closing,1);
   save(&s->control_waiting,0);return;
  }
  int rc=(int)load(&s->control_result);
  save(&s->control_done,0);save(&s->control_waiting,0);
  if(s->control_inflight_seq==s->control_seq && s->control_count) {
   if(rc) {control_finish(s,rc);save(&s->closing,1);return;}
   ++s->control_pos;
  }
 }
 if(!s->control_count)return;
 if(s->control_pos==s->control_count) {control_finish(s,0);return;}
 s->control_ticks=0;s->control_inflight_seq=s->control_seq;s->control_inflight_handle=s->control_handle;
 save(&s->control_done,0);save(&s->control_waiting,1);
 int rc=write_request(s->client,(uint16_t)s->control_handle,s->control_frames+s->control_pos*12,12);
 if(rc) {save(&s->control_result,(uint32_t)rc);save(&s->control_done,1);}
}
typedef struct {
 void (*callback)(const void *);
 void *loop;
 State *owner;
 State *context;
} ScreenMessage;
_Static_assert(sizeof(ScreenMessage)==16,"screen dispatcher ABI");

static void screen_apply(const void *data) {
 const ScreenMessage *message=data;
 State *s=message->context;
 Background *bg=&s->bg;
 if(load(&bg->screen_wanted) && load(&bg->screen_requested) &&
    !load(&s->closing) && !load(&s->ui_suspended) && load(&s->connected)==2) {
  if(!bg->screen_session) {
   bg->screen_session=screen_session_create("TeslaDashboard");
  }
  /* Both setters are idempotent on 3.1.28. A handle can outlive its
     active flag, so renew on the screen loop without allocating again. */
  if(bg->screen_session) {
   screen_session_keep_on(bg->screen_session,1);
   screen_session_start(bg->screen_session,1);
  }
 }else if(bg->screen_session) {
  screen_session_destroy(bg->screen_session);
  bg->screen_session=0;
 }
 save(&bg->screen_held,bg->screen_session!=0);
 save(&bg->screen_queued,0);
}

static void screen_tick(State *s,uint32_t background,uint32_t silent,uint32_t renew) {
 Background *bg=&s->bg;
 uint32_t wanted=load(&bg->screen_requested) && !background && silent<50 &&
                 !load(&s->closing) && load(&s->connected)==2;
 save(&bg->screen_wanted,wanted);
 if(load(&bg->screen_queued) || (wanted==load(&bg->screen_held) && !(wanted && renew)))return;
 /* This is the loop pointer used by uv_brightness, not a screen setting. */
 void *loop=*(void * volatile *)(uintptr_t)0x200b447c;
 if(!loop)return;
 ScreenMessage message={screen_apply,loop,s,s};
 save(&bg->screen_queued,1);
 if(screen_post(&message,sizeof message)<0)save(&bg->screen_queued,0);
}

static int crypto_command(State *s,uint32_t op) {
 uint8_t out[LIMIT];size_t n=0;uint32_t length=s->length;
 int rc=tesla_crypto_rpc(op,load(&s->a),s->data,length,out,sizeof out,&n);
 event(13,(uint32_t)rc,op,load(&s->request),out,n);
 zero(out,sizeof out);zero(s->data,length);return rc;
}
/* The mailbox remains owned by this request until every ATT write has
   completed. Socket callbacks run independently of the BLE worker. */
static int write_frame(State *s,uint16_t handle,uint32_t length,uint32_t chunk) {
 if(!handle || chunk>17)return -22;
 int rc=0;
 uint32_t remaining_waits=800;
 save(&s->bg.frame_handle,handle);
 for(uint32_t offset=0;offset<length;offset+=chunk) {
  if(load(&s->closing) || load(&s->ui_suspended) || load(&s->connected)!=2) {rc=-125;break;}
  uint32_t size=length-offset;
  if(size>chunk)size=chunk;
  save(&s->bg.frame_reply,0);
  rc=write_request(s->client,handle,s->data+offset,(uint16_t)size);
  if(rc)break;
  while(!load(&s->bg.frame_reply)) {
   if(load(&s->closing) || load(&s->ui_suspended) || load(&s->connected)!=2) {rc=-125;break;}
   if(!remaining_waits) {rc=-110;break;}
   --remaining_waits;delay_us(5000);
  }
  if(rc)break;
  rc=(int)load(&s->bg.frame_reply)-1;
  if(rc)break;
 }
 save(&s->bg.frame_handle,0);
 if(rc) {save(&s->bg.ready,0);save(&s->closing,1);}
 return rc;
}

static int command(State *s,uint32_t op) {
 if(op==1) { /* Attach only after the previous link and scan have finished. */
  if(load(&s->bg.active)||load(&s->connected)||load(&s->scanning))return -16;
  if(s->length>31)return -22;
  save(&s->bg.configured,0);save(&s->bg.active,0);save(&s->bg.ready,0);save(&s->bg.phase,BG_START);
  save(&s->bg.ticks,0);save(&s->bg.retry,0);save(&s->bg.error,0);save16(&s->bg.alignment,0);
  zero(s->bg.name,sizeof(s->bg.name));bg_clear_gatt(s);
  if(s->length) {copy(s->bg.name,s->data,s->length);save(&s->bg.configured,1);save(&s->bg.retry,2);}
  save(&s->bg.screen_requested,0);
  save(&s->closing,0);__atomic_fetch_add(&s->generation,1,__ATOMIC_RELEASE);return 0;
 }
 if(op==10) {save(&s->closing,1);return s->control_armed?0:close_link(s);}
 if(load(&s->closing))return -125;
 if(load(&s->bg.active))return -16;
 if((op==2 || op==4) && load(&s->ui_suspended))return -16;
 if(op==2)return start_scan(s);
 if(op==3)return stop_scan(s);
 if(op==4) {
  if(load(&s->scanning)||load(&s->connected)||s->length!=6)return -16;
  save(&s->connected,1);int rc=client_connect(s->client,s->data);
  if(rc)save(&s->connected,0);return rc;
 }
 if(op>=TESLA_RPC_SHA256 && op<=TESLA_RPC_HMAC_SHA256)return crypto_command(s,op);
 if(load(&s->connected)!=2)return -107;
 if(op==5)return discover(s->client,0);
 if(op==6) {uint8_t attr[32]={0};int rc=get_attribute(s->client,(uint16_t)s->a,attr);event(11,rc,s->a,0,attr,32);return rc;}
 if(op==7)return read_request(s->client,(uint16_t)s->a);
 if(op==8) {
  if(s->control_count || load(&s->control_waiting))return -16;
  if(!s->length || s->length>LIMIT)return -22;
  int rc=s->b ? write_frame(s,(uint16_t)s->a,s->length,s->b)
              : write_request(s->client,(uint16_t)s->a,s->data,(uint16_t)s->length);
  if(!rc) {save16(&s->bg.tx,(uint16_t)s->a);if(load16(&s->bg.rx))save(&s->bg.ready,1);}
  return rc;
 }
 if(op==9) {if(s->b>1)return -22;return subscribe(s->client,(uint16_t)s->a,(uint16_t)s->b);}
 if(op==11 || op==12) {
  if(!s->a || s->length!=(op==11?60u:36u))return -22;
  copy(s->stop_frames,s->data+(op==11?24:0),36);
  s->control_armed=1;
  control_begin(s,load(&s->request),s->a,s->data,op==11?2:3,op==12);return 0;
 }
 return -22;
}
static int worker(int argc,char **argv) {
 (void)argc;(void)argv;State *s=ble_state();
 s->scan_cb[0]=16;s->scan_cb[1]=(uintptr_t)on_scan;s->scan_cb[2]=(uintptr_t)on_scan_started;s->scan_cb[3]=(uintptr_t)on_scan_stopped;
 s->gatt_cb[0]=52;s->gatt_cb[1]=(uintptr_t)on_connected;s->gatt_cb[2]=(uintptr_t)on_disconnected;
 s->gatt_cb[3]=(uintptr_t)on_discovered;s->gatt_cb[4]=(uintptr_t)on_read;s->gatt_cb[5]=(uintptr_t)on_write;
 s->gatt_cb[6]=(uintptr_t)on_subscribed;s->gatt_cb[7]=(uintptr_t)on_notify;
 s->instance=instance_create();
 int rc=s->instance?client_create(s->instance,&s->client,s->gatt_cb):-5;
 if(rc) {save(&s->error,(uint32_t)rc);save(&s->status,2);return 0;}
 save(&s->status,1);
 uint32_t beat=load(&s->heartbeat),silent=0,scan_ticks=0,connect_ticks=0;
 uint32_t previous_ms=100,screen_ms=0;
 for(;;) {
  uint32_t background=load(&s->ui_suspended);
  uint32_t now=load(&s->heartbeat);
  if(background || now!=beat){beat=now;silent=0;}else if(silent<5000)silent+=previous_ms;
  if(silent>=5000)save(&s->closing,1);
  if(load(&s->closing)) {
   if(load(&s->connected)==2 && s->control_armed) {
    if(!s->control_shutdown) {s->control_shutdown=1;control_begin(s,0,s->control_handle,s->stop_frames,3,1);}
   }else {int r=close_link(s);if(r)save(&s->error,(uint32_t)r);}
  }
  background_tick(s,background);
  uint32_t req=load(&s->request);
  if(req!=load(&s->ack)) {
   int r=command(s,load(&s->command));save(&s->ack_error,(uint32_t)r);
   save(&s->ack_generation,load(&s->generation));save(&s->ack,req);
  }
  if(load(&s->scanning)==2) {
   if(!(background && load(&s->bg.active))) {if(background || ++scan_ticks>=100)stop_scan(s);}
  }else scan_ticks=0;
  if(load(&s->connected)==1) {
   if(!(background && load(&s->bg.active)) && ++connect_ticks>=150)save(&s->closing,1);
  }else connect_ticks=0;
  control_tick(s);
  screen_ms+=previous_ms;
  screen_tick(s,background,silent/100,screen_ms>=2000);
  if(screen_ms>=2000)screen_ms=0;
  /* BLE socket callbacks have their own thread. An established sleeping link
     needs no Lua heartbeat and no 10 Hz management polling. Keep fast polling
     during scan/connection teardown and pending commands. */
  uint32_t bg_idle=!load(&s->bg.active) || load(&s->bg.phase)!=BG_TEARDOWN;
  uint32_t idle=background && bg_idle && !load(&s->closing) && !load(&s->scanning) &&
                load(&s->connected)!=1 && load(&s->connected)!=3 &&
                load(&s->request)==load(&s->ack) && !s->control_count && !load(&s->control_waiting);
  uint32_t foreground_link=!background && load(&s->bg.configured) && load(&s->connected)==2;
  previous_ms=idle?1000:(foreground_link?10:100);
  delay_us(previous_ms*1000);
 }
}
int o66_payload(volatile o66_mailbox *m) {
 /* This bootstrap is synchronous; only a copied Umem image can outlive it. */
 uint32_t n=m->input;if(n<128 || n>32768 || (n&3))return -22;
 uint8_t *p=zalloc(n+sizeof(State));if(!p)return -12;
 uintptr_t addr=(uintptr_t)p;
 if((addr&7)||addr<=0x3c337078u || addr+n+sizeof(State)>0x3cfefff8u) {release(p);return -14;}
 const uint8_t *source=(const uint8_t *)m+32;
 uint32_t image_crc;
 copy(p,source,n);State *s=(State *)(p+n);
 /* CRC covers the original image: clear the mailbox patch before relocation. */
 *(uint32_t *)(p+4)=0;image_crc=crc(p,n);
 if(relocate(p,source,n,addr-0x20000000u)) {release(p);return -22;}
 s->magic=MAGIC;s->version=VERSION;s->image_size=n;
 s->image_crc=image_crc;*(uint32_t *)(p+4)=(uintptr_t)s;
 /* ble_state() in the copied image now resolves to persistent state. */
 clean_d();barrier();invalidate_i();barrier();
 uintptr_t fn=(uintptr_t)worker;
 uintptr_t source_code=(uintptr_t)source-0x20000000u;
 int (*entry)(int,char **)=(int (*)(int,char **))(fn-source_code+addr-0x20000000u);
 /* Independent NuttX task, following system() nxposix_spawn (not a pthread
    in the short-lived NSH task group). attr size/layout verified in firmware. */
 uint32_t attr[5]={0};int rc=spawn_attr_init(attr);
 if(rc) {release(p);return -rc;}
 ((uint8_t *)attr)[0]=4;((uint8_t *)attr)[1]=100;attr[3]=8192;
 char *args[1]={0};
 rc=task_spawn("o66_ble",entry,0,attr,args,0);
 if(rc<0) {release(p);return rc;}
 s->thread=(uint32_t)rc;
 m->output=(uintptr_t)s;return 0;
}
