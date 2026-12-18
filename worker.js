const CHUNK=20*1024*1024;
const json=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json;charset=utf-8'}});
async function sha(s){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')}
const uid=()=>crypto.randomUUID().replace(/-/g,'').slice(0,16);
async function auth(req,env){const t=(req.headers.get('authorization')||'').replace('Bearer ','');if(!t)return null;const r=await env.DB.prepare('SELECT u.id,u.username,u.nickname FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?').bind(t).first();return r||null}
export default{async fetch(req,env){
 const url=new URL(req.url),p=url.pathname;
 try{
 if(p==='/'||p==='/index.html')return new Response(HTML,{headers:{'content-type':'text/html;charset=utf-8'}});
 if(p.startsWith('/v/'))return play(req,env,p.slice(3));
 if(p==='/api/register'&&req.method==='POST'){const{username,nickname,password}=await req.json();
   if(!/^[\u4e00-\u9fa5a-zA-Z0-9_-]{2,20}$/.test(username||''))return json({error:'用户名要 2-20 位，只能用中文、字母、数字、下划线或连字符，不能有空格'},400);
   if(!password||password.length<6)return json({error:'密码太短，至少 6 位'},400);
   const salt=uid();const id=uid();
   try{await env.DB.prepare('INSERT INTO users(id,username,nickname,salt,pass,created) VALUES(?,?,?,?,?,?)').bind(id,username,nickname||username,salt,await sha(salt+password),Date.now()).run()}
   catch(e){return json({error:'用户名已被占用'},409)}
   return json(await mkSession(env,id,username,nickname||username))}
 if(p==='/api/login'&&req.method==='POST'){const{username,password}=await req.json();
   const u=await env.DB.prepare('SELECT * FROM users WHERE username=?').bind(username||'').first();
   if(!u||u.pass!==await sha(u.salt+(password||'')))return json({error:'用户名或密码不对'},401);
   return json(await mkSession(env,u.id,u.username,u.nickname))}
 if(p==='/api/feed'){const me=await auth(req,env);const q=url.searchParams.get('q')||'';
   let sql=`SELECT v.id,v.title,v.size,v.created,u.username,u.nickname,
     (SELECT COUNT(*) FROM likes WHERE video_id=v.id) likes,
     (SELECT COUNT(*) FROM comments WHERE video_id=v.id) comments,
     ${me?`(SELECT COUNT(*) FROM likes WHERE video_id=v.id AND user_id='${me.id}') liked,`:'0 liked,'}
     ${me?`(SELECT COUNT(*) FROM follows WHERE follower_id='${me.id}' AND followee_id=v.user_id) following`:'0 following'}
     FROM videos v JOIN users u ON u.id=v.user_id WHERE v.hidden=0`;
   const binds=[];
   if(q){sql+=' AND (v.title LIKE ? OR u.username LIKE ? OR u.nickname LIKE ?)';binds.push(`%${q}%`,`%${q}%`,`%${q}%`)}
   sql+=' ORDER BY v.created DESC LIMIT 50';
   const r=await env.DB.prepare(sql).bind(...binds).all();return json({videos:r.results})}
 if(p==='/api/upload'&&req.method==='POST'){const me=await auth(req,env);if(!me)return json({error:'先登录'},401);
   const form=await req.formData();const file=form.get('file');const title=(form.get('title')||'无标题').toString().slice(0,100);
   if(!file||typeof file==='string')return json({error:'没收到文件'},400);
   if(file.size>60*1024*1024)return json({error:'视频超过60MB'},413);
   const buf=await file.arrayBuffer();const id=uid();const n=Math.ceil(buf.byteLength/CHUNK)||1;
   for(let i=0;i<n;i++)await env.KV.put(`v:${id}:${i}`,buf.slice(i*CHUNK,(i+1)*CHUNK));
   await env.DB.prepare('INSERT INTO videos(id,user_id,title,size,chunks,ctype,created) VALUES(?,?,?,?,?,?,?)')
     .bind(id,me.id,title,buf.byteLength,n,file.type||'video/mp4',Date.now()).run();
   return json({ok:true,id})}
 if(p==='/api/like'&&req.method==='POST'){const me=await auth(req,env);if(!me)return json({error:'先登录'},401);
   const{video_id}=await req.json();
   const ex=await env.DB.prepare('SELECT 1 FROM likes WHERE user_id=? AND video_id=?').bind(me.id,video_id).first();
   if(ex)await env.DB.prepare('DELETE FROM likes WHERE user_id=? AND video_id=?').bind(me.id,video_id).run();
   else await env.DB.prepare('INSERT INTO likes(user_id,video_id) VALUES(?,?)').bind(me.id,video_id).run();
   const c=await env.DB.prepare('SELECT COUNT(*) n FROM likes WHERE video_id=?').bind(video_id).first();
   return json({liked:!ex,likes:c.n})}
 if(p==='/api/comments'&&req.method==='GET'){const vid=url.searchParams.get('video_id');
   const r=await env.DB.prepare('SELECT c.text,c.created,u.nickname,u.username FROM comments c JOIN users u ON u.id=c.user_id WHERE c.video_id=? ORDER BY c.created DESC LIMIT 100').bind(vid).all();
   return json({comments:r.results})}
 if(p==='/api/comment'&&req.method==='POST'){const me=await auth(req,env);if(!me)return json({error:'先登录'},401);
   const{video_id,text}=await req.json();if(!text||!text.trim())return json({error:'评论不能为空'},400);
   await env.DB.prepare('INSERT INTO comments(id,video_id,user_id,text,created) VALUES(?,?,?,?,?)').bind(uid(),video_id,me.id,text.trim().slice(0,300),Date.now()).run();
   return json({ok:true})}
 if(p==='/api/follow'&&req.method==='POST'){const me=await auth(req,env);if(!me)return json({error:'先登录'},401);
   const{username}=await req.json();const t=await env.DB.prepare('SELECT id FROM users WHERE username=?').bind(username||'').first();
   if(!t)return json({error:'用户不存在'},404);if(t.id===me.id)return json({error:'不能关注自己'},400);
   const ex=await env.DB.prepare('SELECT 1 FROM follows WHERE follower_id=? AND followee_id=?').bind(me.id,t.id).first();
   if(ex)await env.DB.prepare('DELETE FROM follows WHERE follower_id=? AND followee_id=?').bind(me.id,t.id).run();
   else await env.DB.prepare('INSERT INTO follows(follower_id,followee_id) VALUES(?,?)').bind(me.id,t.id).run();
   return json({following:!ex})}
 if(p==='/api/me'){const me=await auth(req,env);if(!me)return json({error:'未登录'},401);
   const v=await env.DB.prepare('SELECT id,title,size,created FROM videos WHERE user_id=? AND hidden=0 ORDER BY created DESC').bind(me.id).all();
   const f=await env.DB.prepare('SELECT (SELECT COUNT(*) FROM follows WHERE followee_id=?) fans,(SELECT COUNT(*) FROM follows WHERE follower_id=?) following').bind(me.id,me.id).first();
   return json({user:me,videos:v.results,...f})}
 return json({error:'not found'},404);
 }catch(e){return json({error:String(e.message||e)},500)}
}}
async function mkSession(env,id,username,nickname){const token=uid()+uid();
 await env.DB.prepare('INSERT INTO sessions(token,user_id,created) VALUES(?,?,?)').bind(token,id,Date.now()).run();
 return{token,user:{id,username,nickname}}}
async function play(req,env,id){
 const v=await env.DB.prepare('SELECT size,chunks,ctype FROM videos WHERE id=? AND hidden=0').bind(id).first();
 if(!v)return new Response('not found',{status:404});
 let start=0,end=v.size-1;const range=req.headers.get('range');
 if(range){const m=/bytes=(\d*)-(\d*)/.exec(range);if(m){if(m[1])start=+m[1];if(m[2])end=Math.min(+m[2],v.size-1)}}
 const first=Math.floor(start/CHUNK),last=Math.floor(end/CHUNK);
 const stream=new ReadableStream({async start(c){
   for(let i=first;i<=last;i++){const buf=await env.KV.get(`v:${id}:${i}`,'arrayBuffer');
     if(!buf)continue;const s=i===first?start-i*CHUNK:0;const e=i===last?end-i*CHUNK+1:buf.byteLength;
     c.enqueue(new Uint8Array(buf.slice(s,e)))}
   c.close()}});
 return new Response(stream,{status:range?206:200,headers:{
  'content-type':v.ctype||'video/mp4','content-length':String(end-start+1),
  'accept-ranges':'bytes',...(range?{'content-range':`bytes ${start}-${end}/${v.size}`}:{}),
  'cache-control':'public,max-age=86400'}})}
const HTML=`<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="theme-color" content="#000000">
<title>梯多克 Tidok</title>
<style>
:root{--brand:#fe2c55;--brand2:#ff6a3d;--cyan:#25f4ee;--ink:#fff;--dim:rgba(255,255,255,.72);--faint:rgba(255,255,255,.45);
--glass:rgba(18,18,22,.55);--line:rgba(255,255,255,.14);--sheet:#16161c;--field:#23232c;--radius:18px;
--font:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",system-ui,sans-serif}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{height:100%}
body{background:#050507;color:var(--ink);font-family:var(--font);overflow:hidden}
button{font-family:var(--font);cursor:pointer;border:0;background:none;color:inherit}
input,textarea{font-family:var(--font)}
svg{display:block}
#phone{position:relative;width:100%;max-width:430px;height:100dvh;margin:0 auto;background:#000;overflow:hidden}
@media(min-width:500px){#phone{height:min(100dvh,932px);margin-top:max(0px,calc((100dvh - 932px)/2));border-radius:28px;box-shadow:0 0 0 1px rgba(255,255,255,.09),0 30px 90px rgba(0,0,0,.85)}}
/* ---------- feed ---------- */
#feed{position:absolute;inset:0;overflow-y:auto;scroll-snap-type:y mandatory;scrollbar-width:none}
#feed::-webkit-scrollbar{display:none}
.item{position:relative;height:100%;scroll-snap-align:start;scroll-snap-stop:always;background:#000;overflow:hidden}
.item video{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;background:#0a0a0d}
.shade{position:absolute;left:0;right:0;pointer-events:none}
.shade.top{top:0;height:130px;background:linear-gradient(rgba(0,0,0,.55),transparent)}
.shade.bot{bottom:0;height:46%;background:linear-gradient(transparent,rgba(0,0,0,.72) 78%)}
.meta{position:absolute;left:14px;right:86px;bottom:calc(78px + env(safe-area-inset-bottom));z-index:3;text-shadow:0 1px 8px rgba(0,0,0,.6)}
.meta .nick{font-size:17px;font-weight:700;letter-spacing:.2px;display:flex;align-items:baseline;gap:7px;flex-wrap:wrap}
.meta .nick small{font-size:12.5px;font-weight:400;color:var(--dim)}
.meta .title{margin-top:7px;font-size:14.5px;line-height:1.5;color:rgba(255,255,255,.94);word-break:break-word}
.meta .title .tag{color:var(--cyan);font-weight:600}
.meta .when{margin-top:6px;font-size:11.5px;color:var(--faint)}
.rail{position:absolute;right:10px;bottom:calc(92px + env(safe-area-inset-bottom));z-index:4;display:flex;flex-direction:column;align-items:center;gap:19px}
.rail .act{display:flex;flex-direction:column;align-items:center;gap:3px;color:#fff;filter:drop-shadow(0 2px 6px rgba(0,0,0,.55));transition:transform .15s}
.rail .act:active{transform:scale(.88)}
.rail .act .n{font-size:12px;font-weight:600;text-shadow:0 1px 4px rgba(0,0,0,.7)}
.rail .act svg{width:35px;height:35px;fill:#fff}
.rail .act.liked svg{fill:var(--brand)}
.rail .act.pop svg{animation:pop .45s cubic-bezier(.2,2.2,.4,1)}
@keyframes pop{0%{transform:scale(.6)}55%{transform:scale(1.35)}100%{transform:scale(1)}}
.avatarWrap{position:relative;margin-bottom:2px}
.avatar{width:49px;height:49px;border-radius:50%;border:2px solid #fff;display:flex;align-items:center;justify-content:center;
font-size:19px;font-weight:700;color:#fff;text-shadow:0 1px 3px rgba(0,0,0,.35);box-shadow:0 4px 14px rgba(0,0,0,.45)}
.followBtn{position:absolute;left:50%;bottom:-9px;transform:translateX(-50%);width:20px;height:20px;border-radius:50%;
background:var(--brand);color:#fff;display:flex;align-items:center;justify-content:center;box-shadow:0 2px 8px rgba(0,0,0,.5);transition:all .25s}
.followBtn svg{width:12px;height:12px;fill:#fff}
.followBtn.on{background:#fff}.followBtn.on svg{fill:var(--brand)}
.playBadge{position:absolute;inset:0;z-index:2;display:flex;align-items:center;justify-content:center;pointer-events:none;opacity:0;transition:opacity .2s}
.playBadge.show{opacity:1}
.playBadge .disc{width:74px;height:74px;border-radius:50%;background:rgba(0,0,0,.42);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center}
.playBadge svg{width:32px;height:32px;fill:rgba(255,255,255,.92);margin-left:4px}
.bigHeart{position:absolute;z-index:5;width:110px;height:110px;pointer-events:none;transform:translate(-50%,-50%) rotate(-8deg)}
.bigHeart svg{width:100%;height:100%;fill:var(--brand);filter:drop-shadow(0 8px 24px rgba(254,44,85,.55));animation:heartFly .85s cubic-bezier(.2,1.4,.4,1) forwards}
@keyframes heartFly{0%{transform:scale(.3);opacity:0}25%{transform:scale(1.15);opacity:1}45%{transform:scale(.95)}70%{transform:scale(1);opacity:1}100%{transform:scale(1.05) translateY(-26px);opacity:0}}
.prog{position:absolute;left:0;right:0;bottom:calc(64px + env(safe-area-inset-bottom));height:2.5px;background:rgba(255,255,255,.18);z-index:3}
.prog i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--brand),var(--brand2));border-radius:2px}
/* ---------- top bar ---------- */
#top{position:absolute;top:0;left:0;right:0;z-index:10;display:flex;align-items:center;justify-content:space-between;
padding:calc(12px + env(safe-area-inset-top)) 16px 10px;pointer-events:none}
#top>*{pointer-events:auto}
#top .spacer{width:38px}
.brand{text-align:center;text-shadow:0 2px 10px rgba(0,0,0,.65);line-height:1.05}
.brand .zh{font-size:20px;font-weight:800;letter-spacing:3px}
.brand .en{font-size:10px;font-weight:700;letter-spacing:4.5px;color:rgba(255,255,255,.85);margin-top:2px}
.brand .dot{color:var(--brand)}
.iconBtn{width:38px;height:38px;border-radius:50%;display:flex;align-items:center;justify-content:center;color:#fff;filter:drop-shadow(0 2px 6px rgba(0,0,0,.6))}
.iconBtn svg{width:24px;height:24px;fill:#fff}
.iconBtn:active{transform:scale(.9)}
#searchBar{position:absolute;top:0;left:0;right:0;z-index:11;padding:calc(12px + env(safe-area-inset-top)) 14px 12px;
background:linear-gradient(rgba(0,0,0,.75),rgba(0,0,0,.45) 80%,transparent);display:none;align-items:center;gap:10px}
#searchBar.open{display:flex;animation:fadeDown .25s ease}
@keyframes fadeDown{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:none}}
#searchBar .box{flex:1;display:flex;align-items:center;gap:8px;background:rgba(255,255,255,.14);backdrop-filter:blur(14px);
border:1px solid var(--line);border-radius:999px;padding:0 14px;height:40px}
#searchBar .box svg{width:17px;height:17px;fill:var(--dim);flex:none}
#searchBar input{flex:1;background:none;border:0;outline:0;color:#fff;font-size:15px;min-width:0}
#searchBar input::placeholder{color:var(--faint)}
#searchBar .cancel{font-size:15px;color:#fff;padding:6px 2px}
/* ---------- bottom nav ---------- */
#nav{position:absolute;left:0;right:0;bottom:0;z-index:10;display:flex;align-items:flex-end;
background:rgba(8,8,11,.62);backdrop-filter:blur(18px) saturate(1.4);-webkit-backdrop-filter:blur(18px) saturate(1.4);
border-top:1px solid rgba(255,255,255,.08);padding:7px 6px calc(7px + env(safe-area-inset-bottom))}
#nav button{flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;color:var(--dim);font-size:11px;font-weight:600;padding:3px 0;transition:color .2s}
#nav button svg{width:25px;height:25px;fill:currentColor}
#nav button.on{color:#fff}
#nav .plusWrap{flex:1;display:flex;justify-content:center}
#nav .plus{width:48px;height:34px;border-radius:11px;position:relative;display:flex;align-items:center;justify-content:center;
background:linear-gradient(120deg,var(--cyan) 0%,#fff 45%,var(--brand) 100%);box-shadow:0 4px 16px rgba(254,44,85,.4);transition:transform .15s}
#nav .plus:active{transform:scale(.92)}
#nav .plus::before{content:"";position:absolute;inset:2.5px;border-radius:9px;background:#101014}
#nav .plus svg{position:relative;width:19px;height:19px;fill:#fff}
/* ---------- sheets & panels ---------- */
.backdrop{position:absolute;inset:0;z-index:20;background:rgba(0,0,0,.55);opacity:0;pointer-events:none;transition:opacity .3s}
.backdrop.open{opacity:1;pointer-events:auto}
.sheet{position:absolute;left:0;right:0;bottom:0;z-index:21;background:var(--sheet);border-radius:22px 22px 0 0;
transform:translateY(105%);transition:transform .38s cubic-bezier(.32,.9,.3,1);display:flex;flex-direction:column;
max-height:88%;box-shadow:0 -12px 44px rgba(0,0,0,.6)}
.sheet.open{transform:none}
.sheet .handle{width:40px;height:4.5px;border-radius:3px;background:rgba(255,255,255,.22);margin:10px auto 4px;flex:none}
.sheet .sheetHead{display:flex;align-items:center;justify-content:space-between;padding:8px 18px 12px;flex:none}
.sheet .sheetHead h2{font-size:16px;font-weight:700}
.sheet .closeX{width:30px;height:30px;border-radius:50%;background:var(--field);display:flex;align-items:center;justify-content:center}
.sheet .closeX svg{width:14px;height:14px;fill:var(--dim)}
.sheet .sheetBody{overflow-y:auto;padding:0 18px calc(18px + env(safe-area-inset-bottom));scrollbar-width:none}
.sheet .sheetBody::-webkit-scrollbar{display:none}
/* comments */
#cSheet{height:68%}
.cmt{display:flex;gap:11px;padding:12px 0;border-bottom:1px solid rgba(255,255,255,.06)}
.cmt .avatar{width:36px;height:36px;font-size:14px;border:0;flex:none}
.cmt .who{font-size:13px;color:var(--dim);font-weight:600}
.cmt .txt{font-size:14.5px;line-height:1.5;margin-top:2px;word-break:break-word}
.cmt .time{font-size:11px;color:var(--faint);margin-top:3px}
.cEmpty{text-align:center;color:var(--faint);padding:44px 0;font-size:14px}
#cBar{flex:none;display:flex;gap:10px;align-items:center;padding:10px 14px calc(12px + env(safe-area-inset-bottom));
border-top:1px solid rgba(255,255,255,.08);background:var(--sheet)}
#cBar input{flex:1;background:var(--field);border:1px solid transparent;border-radius:999px;color:#fff;
padding:11px 16px;font-size:15px;outline:0;min-width:0}
#cBar input:focus{border-color:rgba(254,44,85,.55)}
#cBar .send{flex:none;width:42px;height:42px;border-radius:50%;background:linear-gradient(135deg,var(--brand),var(--brand2));
display:flex;align-items:center;justify-content:center;box-shadow:0 4px 14px rgba(254,44,85,.4)}
#cBar .send svg{width:18px;height:18px;fill:#fff;margin-left:2px}
#cBar .send:active{transform:scale(.9)}
/* auth */
#authWrap{position:absolute;inset:0;z-index:22;display:none;align-items:center;justify-content:center;padding:22px}
#authWrap.open{display:flex}
#authCard{position:relative;width:100%;max-width:350px;background:rgba(24,24,31,.92);backdrop-filter:blur(20px);
border:1px solid rgba(255,255,255,.1);border-radius:26px;padding:30px 26px 24px;box-shadow:0 26px 70px rgba(0,0,0,.7);
animation:cardIn .35s cubic-bezier(.2,1.3,.4,1)}
@keyframes cardIn{from{opacity:0;transform:translateY(22px) scale(.96)}to{opacity:1;transform:none}}
#authCard .logo{text-align:center;margin-bottom:6px}
#authCard .logo .zh{font-size:27px;font-weight:800;letter-spacing:4px}
#authCard .logo .en{font-size:10.5px;font-weight:700;letter-spacing:5px;color:var(--dim);margin-top:3px}
#authCard .slogan{text-align:center;color:var(--faint);font-size:13px;margin:10px 0 22px}
.tabs{display:flex;background:var(--field);border-radius:999px;padding:4px;margin-bottom:20px}
.tabs button{flex:1;padding:9px 0;border-radius:999px;font-size:14.5px;font-weight:600;color:var(--dim);transition:all .25s}
.tabs button.on{background:#fff;color:#111;box-shadow:0 3px 10px rgba(0,0,0,.35)}
.field{margin-bottom:13px}
.field input{width:100%;background:var(--field);border:1.5px solid transparent;border-radius:14px;color:#fff;
padding:14px 16px;font-size:15.5px;outline:0;transition:border-color .2s}
.field input:focus{border-color:rgba(254,44,85,.6);background:#26262f}
.field input::placeholder{color:var(--faint)}
.bigBtn{width:100%;padding:15px;border-radius:14px;font-size:16px;font-weight:700;color:#fff;margin-top:6px;
background:linear-gradient(120deg,var(--brand),var(--brand2));box-shadow:0 8px 24px rgba(254,44,85,.38);transition:transform .15s,opacity .2s}
.bigBtn:active{transform:scale(.98)}
.bigBtn:disabled{opacity:.55}
#authCard .closeX{position:absolute;top:14px;right:14px;width:30px;height:30px;border-radius:50%;background:var(--field);display:flex;align-items:center;justify-content:center}
#authCard .closeX svg{width:14px;height:14px;fill:var(--dim)}
/* upload */
.drop{border:1.8px dashed rgba(255,255,255,.25);border-radius:var(--radius);padding:34px 18px;text-align:center;
color:var(--dim);transition:all .2s;cursor:pointer;background:rgba(255,255,255,.03)}
.drop.over{border-color:var(--brand);background:rgba(254,44,85,.08);color:#fff}
.drop svg{width:44px;height:44px;fill:var(--faint);margin:0 auto 12px}
.drop .t1{font-size:15.5px;font-weight:600;color:#fff}
.drop .t2{font-size:12.5px;color:var(--faint);margin-top:6px;line-height:1.6}
#uPreview{display:none;border-radius:var(--radius);overflow:hidden;position:relative;background:#000}
#uPreview video{width:100%;max-height:300px;object-fit:contain;display:block}
#uPreview .rePick{position:absolute;right:10px;bottom:10px;background:rgba(0,0,0,.6);backdrop-filter:blur(8px);
border:1px solid var(--line);border-radius:999px;padding:7px 14px;font-size:13px;color:#fff}
#uMeta{display:none;margin-top:10px;font-size:12.5px;color:var(--faint)}
#uProgWrap{display:none;margin-top:16px}
#uProgBar{height:7px;border-radius:4px;background:var(--field);overflow:hidden}
#uProgBar i{display:block;height:100%;width:0;border-radius:4px;background:linear-gradient(90deg,var(--brand),var(--brand2));transition:width .25s}
#uProgTxt{font-size:12.5px;color:var(--dim);margin-top:8px;text-align:center}
/* me */
.meHead{display:flex;flex-direction:column;align-items:center;padding:8px 0 4px;text-align:center}
.meHead .avatar{width:82px;height:82px;font-size:33px;border-width:3px}
.meHead .nick{font-size:20px;font-weight:800;margin-top:12px}
.meHead .uid{font-size:13px;color:var(--faint);margin-top:3px}
.meStats{display:flex;justify-content:center;gap:44px;margin:18px 0 6px}
.meStats div{text-align:center}
.meStats b{font-size:18px;display:block}
.meStats span{font-size:12px;color:var(--faint)}
.meGridTitle{font-size:14px;font-weight:700;margin:18px 0 12px;color:var(--dim)}
.meGrid{display:grid;grid-template-columns:repeat(3,1fr);gap:3px;border-radius:14px;overflow:hidden}
.meGrid .cell{position:relative;aspect-ratio:3/4;background:#1c1c23;overflow:hidden}
.meGrid .cell video{width:100%;height:100%;object-fit:cover;display:block}
.meGrid .cell .cap{position:absolute;left:0;right:0;bottom:0;padding:16px 7px 6px;font-size:11px;line-height:1.35;
background:linear-gradient(transparent,rgba(0,0,0,.75));display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.meEmpty{text-align:center;color:var(--faint);padding:30px 0;font-size:14px}
.logoutBtn{width:100%;margin-top:22px;padding:13px;border-radius:14px;background:var(--field);color:#ff5c72;font-size:15px;font-weight:600}
/* states */
.state{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;color:var(--dim);padding:30px;text-align:center}
.state svg{width:64px;height:64px;fill:rgba(255,255,255,.22)}
.state .t1{font-size:16px;font-weight:600;color:#fff}
.state .t2{font-size:13.5px;color:var(--faint);line-height:1.6}
.spinner{width:42px;height:42px;border-radius:50%;border:3.5px solid rgba(255,255,255,.14);border-top-color:var(--brand);animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
#toast{position:absolute;top:calc(66px + env(safe-area-inset-top));left:50%;transform:translate(-50%,-8px);z-index:40;
background:rgba(30,30,38,.88);backdrop-filter:blur(14px);border:1px solid var(--line);color:#fff;
padding:10px 20px;border-radius:999px;font-size:14px;opacity:0;pointer-events:none;transition:all .3s;max-width:86%;text-align:center;
box-shadow:0 10px 30px rgba(0,0,0,.5)}
#toast.show{opacity:1;transform:translate(-50%,0)}
</style></head><body>
<div id="phone">
 <div id="feed"></div>
 <div id="top">
  <button class="iconBtn" id="muteBtn" aria-label="声音"></button>
  <div class="brand"><div class="zh">梯多克</div><div class="en">TIDOK<span class="dot">.</span></div></div>
  <button class="iconBtn" id="searchBtn" aria-label="搜索"></button>
 </div>
 <div id="searchBar">
  <div class="box"><span id="searchIco"></span><input id="q" placeholder="搜索标题或用户" enterkeyhint="search"></div>
  <button class="cancel" id="searchCancel">取消</button>
 </div>
 <div id="nav">
  <button id="navHome" class="on"></button>
  <div class="plusWrap"><button class="plus" id="navPlus" aria-label="发布"></button></div>
  <button id="navMe"></button>
 </div>
 <div class="backdrop" id="backdrop"></div>
 <div class="sheet" id="cSheet">
  <div class="handle"></div>
  <div class="sheetHead"><h2 id="cTitle">评论</h2><button class="closeX" data-close></button></div>
  <div class="sheetBody" id="cList"></div>
  <div id="cBar"><input id="cText" placeholder="说点什么…" maxlength="300" enterkeyhint="send"><button class="send" id="cSend" aria-label="发送"></button></div>
 </div>
 <div class="sheet" id="uSheet">
  <div class="handle"></div>
  <div class="sheetHead"><h2>发布视频</h2><button class="closeX" data-close></button></div>
  <div class="sheetBody">
   <div class="drop" id="uDrop"></div>
   <div id="uPreview"><video id="uPrevVid" controls playsinline></video><button class="rePick" id="uRePick">换一个</button></div>
   <div id="uMeta"></div>
   <input type="file" id="uFile" accept="video/*" hidden>
   <div class="field" style="margin-top:16px"><input id="uTitle" placeholder="写个标题，带 #标签 更容易被搜到" maxlength="100"></div>
   <div id="uProgWrap"><div id="uProgBar"><i></i></div><div id="uProgTxt"></div></div>
   <button class="bigBtn" id="uBtn">发布</button>
  </div>
 </div>
 <div class="sheet" id="meSheet">
  <div class="handle"></div>
  <div class="sheetHead"><h2>我的</h2><button class="closeX" data-close></button></div>
  <div class="sheetBody" id="meBody"></div>
 </div>
 <div id="authWrap">
  <div id="authCard">
   <button class="closeX" data-close></button>
   <div class="logo"><div class="zh">梯多克</div><div class="en">TIDOK<span style="color:var(--brand)">.</span></div></div>
   <div class="slogan">刷视频，也发你的视频</div>
   <div class="tabs"><button id="tabLogin" class="on">登录</button><button id="tabReg">注册</button></div>
   <div class="field"><input id="aUser" placeholder="用户名（2-20 位，中英文数字均可）" autocomplete="username"></div>
   <div class="field" id="nickField" style="display:none"><input id="aNick" placeholder="昵称（别人看到的名字）"></div>
   <div class="field"><input id="aPass" type="password" placeholder="密码（至少 6 位）" autocomplete="current-password"></div>
   <button class="bigBtn" id="authBtn">登录</button>
  </div>
 </div>
 <div id="toast"></div>
</div>
<script>
var token=localStorage.getItem('tidok_token')||'';
var user=null;try{user=JSON.parse(localStorage.getItem('tidok_user')||'null')}catch(e){}
var mode='login',curVideo=null,curCount=0,muted=true,feedData=[];
function $(id){return document.getElementById(id)}
var ICO={
 heart:'<svg viewBox="0 0 24 24"><path d="M12 21s-7.5-4.9-10-9.3C.4 8.6 2.3 5 5.7 5c2 0 3.4 1.1 4.3 2.4h4C15 6.1 16.3 5 18.3 5c3.4 0 5.3 3.6 3.7 6.7C19.5 16.1 12 21 12 21z" transform="scale(.92) translate(1,0)"/></svg>',
 heartBig:'<svg viewBox="0 0 24 24"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>',
 comment:'<svg viewBox="0 0 24 24"><path d="M12 3C6.5 3 2 6.9 2 11.7c0 2.7 1.5 5.1 3.8 6.6-.2 1.2-.7 2.6-1.6 3.7 2.3-.3 4.4-1.2 5.8-2.2.6.1 1.3.2 2 .2 5.5 0 10-3.9 10-8.3S17.5 3 12 3z"/></svg>',
 share:'<svg viewBox="0 0 24 24"><path d="M13 5.5V3l8 7-8 7v-2.6C6.5 14.4 3.6 16.4 2 20c.2-6.3 3.4-12.4 11-14.5z"/></svg>',
 plus:'<svg viewBox="0 0 24 24"><path d="M11 5h2v6h6v2h-6v6h-2v-6H5v-2h6z"/></svg>',
 check:'<svg viewBox="0 0 24 24"><path d="M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z"/></svg>',
 home:'<svg viewBox="0 0 24 24"><path d="M12 3l9 8h-3v9h-4v-6H10v6H6v-9H3z"/></svg>',
 person:'<svg viewBox="0 0 24 24"><path d="M12 12a5 5 0 1 0-5-5 5 5 0 0 0 5 5zm0 2c-4.4 0-8 2.2-8 5v2h16v-2c0-2.8-3.6-5-8-5z"/></svg>',
 search:'<svg viewBox="0 0 24 24"><path d="M15.5 14h-.8l-.3-.3a6.5 6.5 0 1 0-.7.7l.3.3v.8l5 5 1.5-1.5zm-6 0a4.5 4.5 0 1 1 0-9 4.5 4.5 0 0 1 0 9z"/></svg>',
 play:'<svg viewBox="0 0 24 24"><path d="M8 5v14l11-7z"/></svg>',
 close:'<svg viewBox="0 0 24 24"><path d="M19 6.4 17.6 5 12 10.6 6.4 5 5 6.4 10.6 12 5 17.6 6.4 19 12 13.4 17.6 19 19 17.6 13.4 12z"/></svg>',
 send:'<svg viewBox="0 0 24 24"><path d="M3.4 20.4 21.8 12 3.4 3.6l-.01 6.53L14 12 3.39 13.87z"/></svg>',
 upload:'<svg viewBox="0 0 24 24"><path d="M11 16V5.8L7.4 9.4 6 8l6-6 6 6-1.4 1.4L13 5.8V16zm-7 2h16v4H4z" transform="translate(0,1)"/></svg>',
 film:'<svg viewBox="0 0 24 24"><path d="M4 4h16a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zm2 2v3h3V6zm12 0v3h-3V6zM6 11v3h3v-3zm9 0v3h3v-3zM6 16v2h3v-2zm9 0v2h3v-2z"/></svg>',
 volOff:'<svg viewBox="0 0 24 24"><path d="M3 9v6h4l5 5V4L7 9zm13.6 3 2.7-2.7-1.4-1.4-2.7 2.7-2.7-2.7-1.4 1.4L13.8 12l-2.7 2.7 1.4 1.4 2.7-2.7 2.7 2.7 1.4-1.4z"/></svg>',
 volOn:'<svg viewBox="0 0 24 24"><path d="M3 9v6h4l5 5V4L7 9zm13.5 3a4.5 4.5 0 0 0-2.5-4v8a4.5 4.5 0 0 0 2.5-4zM14 3.2v2.1a7 7 0 0 1 0 13.4v2.1a9 9 0 0 0 0-17.6z"/></svg>'
};
ICO.heart=ICO.heartBig;
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function fmt(n){n=+n||0;if(n>=10000)return (n/10000).toFixed(1).replace(/\.0$/,'')+'w';if(n>=1000)return (n/1000).toFixed(1).replace(/\.0$/,'')+'k';return ''+n}
function ago(ts){var s=(Date.now()-ts)/1000;if(s<60)return'刚刚';if(s<3600)return Math.floor(s/60)+'分钟前';
 if(s<86400)return Math.floor(s/3600)+'小时前';if(s<86400*30)return Math.floor(s/86400)+'天前';
 var d=new Date(ts);return d.getFullYear()+'-'+(d.getMonth()+1)+'-'+d.getDate()}
var PALETTE=[['#fe2c55','#ff6a3d'],['#7c4dff','#00b0ff'],['#00bfa5','#64dd17'],['#ff9100','#ff3d00'],['#d500f9','#651fff'],['#00b8d4','#2962ff'],['#c51162','#aa00ff'],['#33691e','#827717']];
function avatarHTML(name,cls){var s=String(name||'?');var h=0;for(var i=0;i<s.length;i++)h=(h*31+s.charCodeAt(i))>>>0;
 var c=PALETTE[h%PALETTE.length];
 return '<div class="avatar '+(cls||'')+'" style="background:linear-gradient(135deg,'+c[0]+','+c[1]+')">'+esc(s.slice(0,1).toUpperCase())+'</div>'}
var toastTimer;
function toast(t){var el=$('toast');el.textContent=t;el.classList.add('show');
 clearTimeout(toastTimer);toastTimer=setTimeout(function(){el.classList.remove('show')},2300)}
function api(p,opt){opt=opt||{};opt.headers=Object.assign({},opt.headers||{});
 if(token)opt.headers.authorization='Bearer '+token;
 return fetch(p,opt).then(function(r){return r.json().catch(function(){return{}}).then(function(d){
  if(!r.ok)throw new Error(d.error||('出错了 '+r.status));return d})})}
/* ---------- chrome ---------- */
$('muteBtn').innerHTML=ICO.volOff;
$('searchBtn').innerHTML=ICO.search;
$('searchIco').innerHTML=ICO.search;
$('navHome').innerHTML=ICO.home+'<span>首页</span>';
$('navMe').innerHTML=ICO.person+'<span>我的</span>';
$('navPlus').innerHTML=ICO.plus;
$('cSend').innerHTML=ICO.send;
document.querySelectorAll('[data-close]').forEach(function(b){b.innerHTML=ICO.close;b.onclick=closeAll});
$('uDrop').innerHTML=ICO.upload+'<div class="t1">点这里选视频，或拖进来</div><div class="t2">竖屏效果最好 · 上限 60MB<br>发出去所有人都能刷到</div>';
function openSheet(id){closeAll(true);$(id).classList.add('open');$('backdrop').classList.add('open')}
function closeAll(keepBackdrop){document.querySelectorAll('.sheet').forEach(function(s){s.classList.remove('open')});
 $('authWrap').classList.remove('open');
 if(!keepBackdrop)$('backdrop').classList.remove('open')}
$('backdrop').onclick=closeAll;
$('muteBtn').onclick=function(){muted=!muted;$('muteBtn').innerHTML=muted?ICO.volOff:ICO.volOn;
 document.querySelectorAll('.item video').forEach(function(v){v.muted=muted});
 toast(muted?'已静音':'声音开')};
/* ---------- feed ---------- */
function titleHTML(t){return esc(t).replace(/#([^\s#]+)/g,'<span class="tag">#$1</span>')}
function stateHTML(icon,t1,t2){return '<div class="state">'+icon+'<div class="t1">'+t1+'</div><div class="t2">'+t2+'</div></div>'}
function loadFeed(q){
 var f=$('feed');
 f.innerHTML='<div class="state"><div class="spinner"></div><div class="t2">加载中…</div></div>';
 return api('/api/feed'+(q?'?q='+encodeURIComponent(q):'')).then(function(d){
  feedData=d.videos;f.innerHTML='';
  if(!d.videos.length){f.innerHTML=stateHTML(ICO.film,q?'没搜到':'还没有视频',
   q?'换个关键词试试':'点下面中间的 + ，发第一条吧');return}
  d.videos.forEach(function(v){f.appendChild(itemEl(v))});
  observe();
 }).catch(function(e){f.innerHTML=stateHTML(ICO.film,'加载失败',esc(e.message)+'<br>下拉或点首页重试')});
}
function itemEl(v){
 var div=document.createElement('div');div.className='item';div.dataset.id=v.id;
 var mine=user&&user.username===v.username;
 div.innerHTML=
  '<video src="/v/'+v.id+'" loop playsinline preload="metadata" '+(muted?'muted':'')+'></video>'+
  '<div class="shade top"></div><div class="shade bot"></div>'+
  '<div class="playBadge"><div class="disc">'+ICO.play+'</div></div>'+
  '<div class="meta"><div class="nick">'+esc(v.nickname)+'<small>@'+esc(v.username)+'</small></div>'+
  '<div class="title">'+titleHTML(v.title)+'</div><div class="when">'+ago(v.created)+'</div></div>'+
  '<div class="rail">'+
   '<div class="avatarWrap">'+avatarHTML(v.nickname)+
    (mine?'':'<button class="followBtn'+(v.following?' on':'')+'" aria-label="关注">'+(v.following?ICO.check:ICO.plus)+'</button>')+
   '</div>'+
   '<button class="act likeBtn'+(v.liked?' liked':'')+'">'+ICO.heart+'<span class="n">'+fmt(v.likes)+'</span></button>'+
   '<button class="act cmtBtn">'+ICO.comment+'<span class="n">'+fmt(v.comments)+'</span></button>'+
   '<button class="act shareBtn">'+ICO.share+'<span class="n">分享</span></button>'+
  '</div><div class="prog"><i></i></div>';
 var vid=div.querySelector('video'),badge=div.querySelector('.playBadge'),bar=div.querySelector('.prog i');
 vid.addEventListener('timeupdate',function(){if(vid.duration)bar.style.width=(vid.currentTime/vid.duration*100)+'%'});
 vid.addEventListener('play',function(){badge.classList.remove('show')});
 vid.addEventListener('pause',function(){if(div.classList.contains('active'))badge.classList.add('show')});
 var tapTimer=null;
 vid.addEventListener('click',function(e){
  if(tapTimer){clearTimeout(tapTimer);tapTimer=null;doubleTap(div,v,e);return}
  tapTimer=setTimeout(function(){tapTimer=null;
   if(vid.paused){vid.muted=muted;vid.play().catch(function(){})}else vid.pause()},260);
 });
 var likeBtn=div.querySelector('.likeBtn');
 likeBtn.onclick=function(){doLike(div,v,true)};
 div.querySelector('.cmtBtn').onclick=function(){openComments(v)};
 div.querySelector('.shareBtn').onclick=function(){shareVideo(v)};
 var fb=div.querySelector('.followBtn');
 if(fb)fb.onclick=function(){doFollow(fb,v)};
 return div;
}
function doubleTap(div,v,e){
 var r=div.getBoundingClientRect();
 var h=document.createElement('div');h.className='bigHeart';
 h.style.left=(e.clientX-r.left)+'px';h.style.top=(e.clientY-r.top)+'px';
 h.innerHTML=ICO.heartBig;div.appendChild(h);
 setTimeout(function(){h.remove()},900);
 if(!v.liked)doLike(div,v,false);
}
function doLike(div,v,animate){
 if(needLogin())return;
 var btn=div.querySelector('.likeBtn');
 if(animate){btn.classList.remove('pop');void btn.offsetWidth;btn.classList.add('pop')}
 api('/api/like',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({video_id:v.id})})
 .then(function(d){v.liked=d.liked?1:0;v.likes=d.likes;
  btn.classList.toggle('liked',!!d.liked);btn.querySelector('.n').textContent=fmt(d.likes);
  if(d.liked&&!animate){btn.classList.remove('pop');void btn.offsetWidth;btn.classList.add('pop')}})
 .catch(function(e){toast(e.message)});
}
function doFollow(btn,v){
 if(needLogin())return;
 api('/api/follow',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:v.username})})
 .then(function(d){v.following=d.following?1:0;
  btn.classList.toggle('on',!!d.following);btn.innerHTML=d.following?ICO.check:ICO.plus;
  toast(d.following?'已关注 @'+v.nickname:'已取消关注')})
 .catch(function(e){toast(e.message)});
}
function shareVideo(v){
 var url=location.origin+'/?v='+v.id;
 var data={title:'梯多克 Tidok',text:v.title+' — @'+v.nickname,url:url};
 if(navigator.share){navigator.share(data).catch(function(){})}
 else if(navigator.clipboard){navigator.clipboard.writeText(url).then(function(){toast('链接已复制，发给朋友吧')})}
 else toast(url);
}
var obs=null;
function observe(){
 if(obs)obs.disconnect();
 obs=new IntersectionObserver(function(es){
  es.forEach(function(e){
   var vid=e.target.querySelector('video');if(!vid)return;
   if(e.isIntersecting){e.target.classList.add('active');vid.muted=muted;
    vid.play().catch(function(){vid.muted=true;vid.play().catch(function(){})})}
   else{e.target.classList.remove('active');vid.pause();
    e.target.querySelector('.playBadge').classList.remove('show')}
  });
 },{root:$('feed'),threshold:.62});
 document.querySelectorAll('.item').forEach(function(i){obs.observe(i)});
}
/* ---------- search / nav ---------- */
$('searchBtn').onclick=function(){$('searchBar').classList.add('open');setTimeout(function(){$('q').focus()},60)};
$('searchCancel').onclick=function(){$('searchBar').classList.remove('open');
 if($('q').value){$('q').value='';loadFeed()}};
$('q').addEventListener('keydown',function(e){if(e.key==='Enter'){
 $('searchBar').classList.remove('open');$('q').blur();loadFeed(e.target.value.trim())}});
function setNav(which){$('navHome').classList.toggle('on',which==='home');
 $('navMe').classList.toggle('on',which==='me')}
$('navHome').onclick=function(){closeAll();setNav('home');$('q').value='';
 $('feed').scrollTo({top:0});loadFeed()};
$('navPlus').onclick=function(){if(needLogin())return;openSheet('uSheet')};
$('navMe').onclick=function(){if(needLogin())return;setNav('me');openMe()};
/* ---------- comments ---------- */
function openComments(v){
 curVideo=v;curCount=v.comments;
 $('cTitle').textContent='评论 · '+fmt(v.comments);
 $('cList').innerHTML='<div class="cEmpty">加载中…</div>';
 openSheet('cSheet');
 api('/api/comments?video_id='+v.id).then(function(d){renderComments(d.comments)})
 .catch(function(e){$('cList').innerHTML='<div class="cEmpty">'+esc(e.message)+'</div>'});
}
function renderComments(list){
 $('cList').innerHTML=list.length?list.map(function(c){
  return '<div class="cmt">'+avatarHTML(c.nickname)+'<div><div class="who">@'+esc(c.nickname)+'</div>'+
  '<div class="txt">'+esc(c.text)+'</div><div class="time">'+ago(c.created)+'</div></div></div>'}).join('')
 :'<div class="cEmpty">还没有评论<br>来抢沙发</div>';
}
function doComment(){
 if(needLogin())return;
 var text=$('cText').value.trim();if(!text)return toast('先写点什么');
 $('cSend').disabled=true;
 api('/api/comment',{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({video_id:curVideo.id,text:text})})
 .then(function(){$('cText').value='';curVideo.comments++;curCount=curVideo.comments;
  $('cTitle').textContent='评论 · '+fmt(curCount);
  var item=document.querySelector('.item[data-id="'+curVideo.id+'"] .cmtBtn .n');
  if(item)item.textContent=fmt(curCount);
  return api('/api/comments?video_id='+curVideo.id)})
 .then(function(d){renderComments(d.comments);$('cList').scrollTop=0})
 .catch(function(e){toast(e.message)})
 .then(function(){$('cSend').disabled=false});
}
$('cSend').onclick=doComment;
$('cText').addEventListener('keydown',function(e){if(e.key==='Enter')doComment()});
/* ---------- auth ---------- */
function needLogin(){if(user)return false;openAuth();return true}
function openAuth(){closeAll(true);$('backdrop').classList.add('open');$('authWrap').classList.add('open')}
function setMode(m){mode=m;
 $('tabLogin').classList.toggle('on',m==='login');
 $('tabReg').classList.toggle('on',m==='register');
 $('nickField').style.display=m==='register'?'block':'none';
 $('authBtn').textContent=m==='login'?'登录':'注册并登录';
 $('aPass').autocomplete=m==='login'?'current-password':'new-password'}
$('tabLogin').onclick=function(){setMode('login')};
$('tabReg').onclick=function(){setMode('register')};
function doAuth(){
 var btn=$('authBtn');btn.disabled=true;btn.textContent='请稍等…';
 api('/api/'+mode,{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({username:$('aUser').value.trim(),nickname:$('aNick').value.trim(),password:$('aPass').value})})
 .then(function(d){token=d.token;user=d.user;
  localStorage.setItem('tidok_token',token);localStorage.setItem('tidok_user',JSON.stringify(user));
  closeAll();toast('欢迎，'+user.nickname);loadFeed()})
 .catch(function(e){toast(e.message)})
 .then(function(){btn.disabled=false;setMode(mode)});
}
$('authBtn').onclick=doAuth;
$('aPass').addEventListener('keydown',function(e){if(e.key==='Enter')doAuth()});
/* ---------- upload ---------- */
var pickedFile=null,prevURL=null;
function pickFile(f){
 if(!f)return;
 if(f.type&&f.type.indexOf('video/')!==0)return toast('这不是视频文件');
 if(f.size>60*1024*1024)return toast('视频超过 60MB，换个小的');
 pickedFile=f;
 if(prevURL)URL.revokeObjectURL(prevURL);
 prevURL=URL.createObjectURL(f);
 $('uPrevVid').src=prevURL;
 $('uDrop').style.display='none';$('uPreview').style.display='block';
 $('uMeta').style.display='block';
 $('uMeta').textContent=f.name+' · '+(f.size/1048576).toFixed(1)+' MB';
 if(!$('uTitle').value)$('uTitle').value=f.name.replace(/\.[^.]+$/,'').slice(0,60);
}
$('uDrop').onclick=function(){$('uFile').click()};
$('uRePick').onclick=function(){$('uFile').click()};
$('uFile').onchange=function(){pickFile(this.files[0]);this.value=''};
['dragenter','dragover'].forEach(function(ev){$('uDrop').addEventListener(ev,function(e){
 e.preventDefault();$('uDrop').classList.add('over')})});
['dragleave','drop'].forEach(function(ev){$('uDrop').addEventListener(ev,function(e){
 e.preventDefault();$('uDrop').classList.remove('over')})});
$('uDrop').addEventListener('drop',function(e){pickFile(e.dataTransfer.files[0])});
$('uBtn').onclick=function(){
 if(!pickedFile)return toast('先选个视频');
 var btn=$('uBtn');btn.disabled=true;btn.textContent='发布中…';
 $('uProgWrap').style.display='block';
 var bar=$('uProgBar').querySelector('i'),txt=$('uProgTxt');
 bar.style.width='0%';txt.textContent='上传中 0%';
 var fd=new FormData();fd.append('file',pickedFile);
 fd.append('title',$('uTitle').value.trim()||'无标题');
 var xhr=new XMLHttpRequest();
 xhr.open('POST','/api/upload');
 if(token)xhr.setRequestHeader('authorization','Bearer '+token);
 xhr.upload.onprogress=function(e){if(e.lengthComputable){
  var p=Math.round(e.loaded/e.total*100);bar.style.width=p+'%';
  txt.textContent=p<100?'上传中 '+p+'%':'上传完了，正在入库…'}};
 xhr.onload=function(){
  btn.disabled=false;btn.textContent='发布';$('uProgWrap').style.display='none';
  var d={};try{d=JSON.parse(xhr.responseText)}catch(e){}
  if(xhr.status>=200&&xhr.status<300){
   toast('发布成功');pickedFile=null;$('uTitle').value='';
   $('uPreview').style.display='none';$('uMeta').style.display='none';$('uDrop').style.display='block';
   closeAll();setNav('home');loadFeed();
  }else toast(d.error||('发布失败 '+xhr.status));
 };
 xhr.onerror=function(){btn.disabled=false;btn.textContent='发布';
  $('uProgWrap').style.display='none';toast('网络出错，再试一次')};
 xhr.send(fd);
};
/* ---------- me ---------- */
function openMe(){
 $('meBody').innerHTML='<div class="cEmpty">加载中…</div>';
 openSheet('meSheet');
 api('/api/me').then(function(d){
  $('meBody').innerHTML=
   '<div class="meHead">'+avatarHTML(d.user.nickname)+
   '<div class="nick">'+esc(d.user.nickname)+'</div><div class="uid">@'+esc(d.user.username)+'</div></div>'+
   '<div class="meStats"><div><b>'+fmt(d.following)+'</b><span>关注</span></div>'+
   '<div><b>'+fmt(d.fans)+'</b><span>粉丝</span></div>'+
   '<div><b>'+fmt(d.videos.length)+'</b><span>作品</span></div></div>'+
   '<div class="meGridTitle">我的作品</div>'+
   (d.videos.length?'<div class="meGrid">'+d.videos.map(function(v){
     return '<div class="cell"><video src="/v/'+v.id+'#t=0.1" preload="metadata" muted playsinline></video>'+
     '<div class="cap">'+esc(v.title)+'</div></div>'}).join('')+'</div>'
    :'<div class="meEmpty">还没发过视频<br>点中间的 + 发第一条</div>')+
   '<button class="logoutBtn" id="logoutBtn">退出登录</button>';
  $('logoutBtn').onclick=function(){token='';user=null;
   localStorage.removeItem('tidok_token');localStorage.removeItem('tidok_user');
   closeAll();setNav('home');toast('已退出');loadFeed()};
 }).catch(function(e){toast(e.message)});
}
loadFeed();
</script></body></html>
`;
