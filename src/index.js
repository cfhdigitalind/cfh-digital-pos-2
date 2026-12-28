const schema = [
`CREATE TABLE IF NOT EXISTS branches (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,address TEXT DEFAULT '',active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,username TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('owner','admin','manager','cashier')),branch_id INTEGER REFERENCES branches(id),active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS applicators (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,username TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS applicator_sessions (token_hash TEXT PRIMARY KEY,applicator_id INTEGER NOT NULL REFERENCES applicators(id),expires_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,branch_id INTEGER REFERENCES branches(id),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,sku TEXT DEFAULT '',barcode TEXT DEFAULT '',category_id INTEGER REFERENCES categories(id),price INTEGER NOT NULL DEFAULT 0,cost INTEGER NOT NULL DEFAULT 0,stock INTEGER NOT NULL DEFAULT 0,branch_id INTEGER REFERENCES branches(id),active INTEGER NOT NULL DEFAULT 1,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS transactions (id INTEGER PRIMARY KEY AUTOINCREMENT,invoice TEXT NOT NULL UNIQUE,branch_id INTEGER REFERENCES branches(id),cashier_id INTEGER REFERENCES users(id),subtotal INTEGER NOT NULL,discount INTEGER NOT NULL DEFAULT 0,total INTEGER NOT NULL,paid INTEGER NOT NULL,change_amount INTEGER NOT NULL DEFAULT 0,payment_method TEXT NOT NULL DEFAULT 'Tunai',status TEXT NOT NULL DEFAULT 'completed',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS transaction_items (id INTEGER PRIMARY KEY AUTOINCREMENT,transaction_id INTEGER NOT NULL REFERENCES transactions(id),product_id INTEGER REFERENCES products(id),product_name TEXT NOT NULL,price INTEGER NOT NULL,quantity INTEGER NOT NULL,cost INTEGER NOT NULL DEFAULT 0,line_total INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),expires_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS activity_logs (id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER REFERENCES users(id),branch_id INTEGER REFERENCES branches(id),action TEXT NOT NULL,detail TEXT DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,phone TEXT NOT NULL UNIQUE,email TEXT DEFAULT '',password_hash TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS customer_sessions (token_hash TEXT PRIMARY KEY,customer_id INTEGER NOT NULL REFERENCES customers(id),expires_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS customer_orders (id INTEGER PRIMARY KEY AUTOINCREMENT,customer_id INTEGER NOT NULL REFERENCES customers(id),branch_id INTEGER NOT NULL REFERENCES branches(id),status TEXT NOT NULL DEFAULT 'menunggu',subtotal INTEGER NOT NULL,total INTEGER NOT NULL,notes TEXT DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS customer_order_items (id INTEGER PRIMARY KEY AUTOINCREMENT,order_id INTEGER NOT NULL REFERENCES customer_orders(id),product_id INTEGER REFERENCES products(id),product_name TEXT NOT NULL,price INTEGER NOT NULL,quantity INTEGER NOT NULL,line_total INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS customer_points_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT,customer_id INTEGER NOT NULL REFERENCES customers(id),order_id INTEGER REFERENCES customer_orders(id),points INTEGER NOT NULL,description TEXT DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS scanner_pairs (id INTEGER PRIMARY KEY AUTOINCREMENT,code TEXT NOT NULL UNIQUE,user_id INTEGER NOT NULL REFERENCES users(id),branch_id INTEGER NOT NULL REFERENCES branches(id),scanner_token_hash TEXT,expires_at INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS scanner_events (id INTEGER PRIMARY KEY AUTOINCREMENT,pair_id INTEGER NOT NULL REFERENCES scanner_pairs(id),barcode TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,consumed INTEGER NOT NULL DEFAULT 0)`,
`CREATE TABLE IF NOT EXISTS loyalty_settings (id INTEGER PRIMARY KEY CHECK(id=1),enabled INTEGER NOT NULL DEFAULT 0,spend_amount INTEGER NOT NULL DEFAULT 10000,points_per_spend INTEGER NOT NULL DEFAULT 1,redeem_points INTEGER NOT NULL DEFAULT 100,redeem_value INTEGER NOT NULL DEFAULT 5000)`,
`INSERT OR IGNORE INTO loyalty_settings(id) VALUES(1)`
];

const json = (data, status=200) => new Response(JSON.stringify(data), {status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store','access-control-allow-origin':'*'}});
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function digest(s){ return hex(await crypto.subtle.digest('SHA-256',enc.encode(s))); }
async function passwordHash(password,salt){const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:100000,hash:'SHA-256'},key,256);return hex(bits);}
async function hashPassword(p){const salt=crypto.randomUUID();return salt+':'+await passwordHash(p,salt);}
async function verifyPassword(p,stored){const [salt,h]=stored.split(':');return !!salt && await passwordHash(p,salt)===h;}
const token = () => crypto.randomUUID()+crypto.randomUUID().replaceAll('-','');
const roleLabel = r => ({applicator:'Aplikator',owner:'Owner',admin:'Admin',manager:'Kepala Cabang',cashier:'Kasir'}[r]||r);
async function body(req){try{return await req.json()}catch{return {}}}
async function init(db){for(const q of schema)await db.prepare(q).run();}
function scope(user){return ['owner','applicator'].includes(user.role)?null:user.branch_id;}
async function auth(req,env){const raw=req.headers.get('authorization')?.replace(/^Bearer\s+/i,'');if(!raw)return null;const hash=await digest(raw);const row=await env.DB.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1').bind(hash,Date.now()).first();if(row)return row;return await env.DB.prepare("SELECT a.id,a.name,a.username,a.active,NULL branch_id,'applicator' role FROM applicator_sessions s JOIN applicators a ON a.id=s.applicator_id WHERE s.token_hash=? AND s.expires_at>? AND a.active=1").bind(hash,Date.now()).first();}
function canManageUsers(u){return ['applicator','owner','admin'].includes(u.role);}
function allowedBranch(u,b){return ['applicator','owner'].includes(u.role)||Number(u.branch_id)===Number(b);}
async function log(db,u,action,detail=''){await db.prepare('INSERT INTO activity_logs(user_id,branch_id,action,detail) VALUES(?,?,?,?)').bind(u?.role==='applicator'?null:(u?.id||null),u?.role==='applicator'?null:(u?.branch_id||null),action,detail).run();}
export default {
 async fetch(req,env){
  const url=new URL(req.url), path=url.pathname;
  if(req.method==='OPTIONS')return new Response(null,{headers:{'access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','access-control-allow-headers':'Content-Type,Authorization'}});
  if(!path.startsWith('/api/'))return env.ASSETS.fetch(req);
  try{
   await init(env.DB);
   if(path==='/api/health')return json({ok:true,app:'CFH DIGITAL POS 2'});
   if(path==='/api/setup-status'){const n=await env.DB.prepare('SELECT COUNT(*) n FROM users').first();return json({setup:Number(n.n)===0});}
   if(path==='/api/setup'&&req.method==='POST'){
    const n=await env.DB.prepare('SELECT COUNT(*) n FROM users').first();if(Number(n.n)>0)return json({error:'Akun Owner sudah dibuat.'},409);
    const b=await body(req);if(!b.name||!b.username||!b.password||String(b.password).length<2)return json({error:'Lengkapi nama, username, dan kata sandi minimal 2 karakter.'},400);
    const branch=await env.DB.prepare('INSERT INTO branches(name,address) VALUES(?,?)').bind(b.branchName||'Cabang Utama',b.address||'').run();
    await env.DB.prepare('INSERT INTO users(name,username,password_hash,role,branch_id) VALUES(?,?,? ,?,?)').bind(b.name,b.username,await hashPassword(b.password),'owner',branch.meta.last_row_id).run();
    return json({ok:true,message:'Akun Owner berhasil dibuat. Silakan login.'});
   }
   if(path==='/api/login'&&req.method==='POST'){
    const b=await body(req),u=await env.DB.prepare('SELECT * FROM users WHERE username=? AND active=1').bind(b.username||'').first();
    if(!u||!await verifyPassword(b.password||'',u.password_hash)){const op=await env.DB.prepare('SELECT * FROM applicators WHERE username=? AND active=1').bind(b.username||'').first();if(!op||!await verifyPassword(b.password||'',op.password_hash))return json({error:'Username atau kata sandi salah.'},401);const t=token();await env.DB.prepare('INSERT INTO applicator_sessions(token_hash,applicator_id,expires_at) VALUES(?,?,?)').bind(await digest(t),op.id,Date.now()+7*86400000).run();await log(env.DB,{...op,role:'applicator'},'LOGIN','Masuk sebagai Aplikator');return json({token:t,user:{id:op.id,name:op.name,username:op.username,role:'applicator',role_label:'Aplikator',branch_id:null}});}
    const t=token();await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await digest(t),u.id,Date.now()+7*86400000).run();
    await log(env.DB,u,'LOGIN','Masuk ke aplikasi');
    return json({token:t,user:{id:u.id,name:u.name,username:u.username,role:u.role,role_label:roleLabel(u.role),branch_id:u.branch_id}});
   }
   if(path.startsWith('/api/customer/')) {
    const customerToken=req.headers.get('authorization')?.replace(/^Bearer\s+/i,'');
    const customerAuth=async()=>{if(!customerToken)return null;return await env.DB.prepare('SELECT c.* FROM customer_sessions s JOIN customers c ON c.id=s.customer_id WHERE s.token_hash=? AND s.expires_at>? AND c.active=1').bind(await digest(customerToken),Date.now()).first();};
    if(path==='/api/customer/branches'&&req.method==='GET'){
     const rows=await env.DB.prepare('SELECT id,name,address FROM branches WHERE active=1 ORDER BY name').all();
     return json({branches:rows.results});
    }
    if(path==='/api/customer/register'&&req.method==='POST'){
     const b=await body(req);if(!b.name||!b.phone||!b.password||String(b.password).length<2)return json({error:'Nama, nomor HP, dan kata sandi minimal 2 karakter wajib diisi.'},400);
     let result;
     try{
      result=await env.DB.prepare('INSERT INTO customers(name,phone,email,password_hash) VALUES(?,?,?,?)').bind(b.name.trim(),b.phone.trim(),b.email||'',await hashPassword(b.password)).run();
     }catch(e){
      if(String(e?.message||e).includes('customers.phone')||String(e?.message||e).includes('UNIQUE constraint failed')){
       return json({error:'Nomor HP ini sudah terdaftar. Silakan masuk menggunakan nomor HP dan kata sandi Anda.'},409);
      }
      throw e;
     }
     const t=token();await env.DB.prepare('INSERT INTO customer_sessions(token_hash,customer_id,expires_at) VALUES(?,?,?)').bind(await digest(t),result.meta.last_row_id,Date.now()+30*86400000).run();
     return json({ok:true,token:t,customer:{id:result.meta.last_row_id,name:b.name,phone:b.phone}});
    }
    if(path==='/api/customer/login'&&req.method==='POST'){
     const b=await body(req),c=await env.DB.prepare('SELECT * FROM customers WHERE phone=? AND active=1').bind(b.phone||'').first();
     if(!c||!await verifyPassword(b.password||'',c.password_hash))return json({error:'Nomor HP atau kata sandi salah.'},401);
     const t=token();await env.DB.prepare('INSERT INTO customer_sessions(token_hash,customer_id,expires_at) VALUES(?,?,?)').bind(await digest(t),c.id,Date.now()+30*86400000).run();
     return json({ok:true,token:t,customer:{id:c.id,name:c.name,phone:c.phone}});
    }
    if(path==='/api/customer/products'&&req.method==='GET'){
     const branch=Number(url.searchParams.get('branch'));if(!branch)return json({error:'Pilih cabang terlebih dahulu.'},400);
     const rows=await env.DB.prepare('SELECT id,name,sku,barcode,price,stock,category_id FROM products WHERE branch_id=? AND active=1 ORDER BY name').bind(branch).all();
     const b=await env.DB.prepare('SELECT id,name,address FROM branches WHERE id=? AND active=1').bind(branch).first();
     return json({branch:b,products:rows.results,server_time:Date.now()});
    }
    const c=await customerAuth();if(!c)return json({error:'Silakan login sebagai pelanggan.'},401);
    if(path==='/api/customer/me')return json({customer:{id:c.id,name:c.name,phone:c.phone}});
    if(path==='/api/customer/logout'&&req.method==='POST'){await env.DB.prepare('DELETE FROM customer_sessions WHERE token_hash=?').bind(await digest(customerToken)).run();return json({ok:true});}
    if(path==='/api/customer/orders'&&req.method==='GET'){
     const rows=await env.DB.prepare('SELECT o.*,b.name branch_name FROM customer_orders o JOIN branches b ON b.id=o.branch_id WHERE o.customer_id=? ORDER BY o.id DESC LIMIT 50').bind(c.id).all();
     const points=await env.DB.prepare('SELECT COALESCE(SUM(points),0) total FROM customer_points_ledger WHERE customer_id=?').bind(c.id).first().catch(()=>({total:0}));
     return json({orders:rows.results,points:Number(points.total||0)});
    }
    if(path==='/api/customer/orders'&&req.method==='POST'){
     const b=await body(req),branch=Number(b.branch_id);if(!branch||!Array.isArray(b.items)||!b.items.length)return json({error:'Pilih cabang dan produk.'},400);
     const exists=await env.DB.prepare('SELECT id FROM branches WHERE id=? AND active=1').bind(branch).first();if(!exists)return json({error:'Cabang tidak tersedia.'},400);
     let subtotal=0,lines=[];for(const item of b.items){const p=await env.DB.prepare('SELECT id,name,price,stock FROM products WHERE id=? AND branch_id=? AND active=1').bind(Number(item.id),branch).first();const qty=Math.max(1,Math.floor(Number(item.quantity)||1));if(!p||p.stock<qty)return json({error:'Stok tidak cukup untuk '+(p?.name||'produk')},400);subtotal+=p.price*qty;lines.push({p,qty});}
     const order=await env.DB.prepare('INSERT INTO customer_orders(customer_id,branch_id,subtotal,total,notes) VALUES(?,?,?,?,?)').bind(c.id,branch,subtotal,subtotal,String(b.notes||'')).run();
     for(const line of lines)await env.DB.prepare('INSERT INTO customer_order_items(order_id,product_id,product_name,price,quantity,line_total) VALUES(?,?,?,?,?,?)').bind(order.meta.last_row_id,line.p.id,line.p.name,line.p.price,line.qty,line.p.price*line.qty).run();
     return json({ok:true,order_id:order.meta.last_row_id,status:'menunggu konfirmasi',message:'Pesanan terkirim ke cabang. Poin akan dihitung setelah transaksi dibayar.'});
    }
    return json({error:'Endpoint pelanggan tidak ditemukan.'},404);
   }
   if(path==='/api/scanner/connect'&&req.method==='POST'){
    const b=await body(req),code=String(b.code||'').replace(/\D/g,'').slice(0,6);
    if(!/^\d{6}$/.test(code))return json({error:'Masukkan kode pairing 6 angka.'},400);
    const pair=await env.DB.prepare('SELECT * FROM scanner_pairs WHERE code=? AND expires_at>?').bind(code,Date.now()).first();
    if(!pair)return json({error:'Kode pairing tidak ditemukan atau sudah kedaluwarsa. Buat kode baru di layar kasir.'},404);
    const scannerToken=token(),hash=await digest(scannerToken);
    await env.DB.prepare('UPDATE scanner_pairs SET scanner_token_hash=? WHERE id=?').bind(hash,pair.id).run();
    return json({ok:true,scanner_token:scannerToken,mode:'cashier'});
   }
   if(path==='/api/scanner/scan'&&req.method==='POST'){
    const b=await body(req),raw=String(req.headers.get('authorization')||'').replace(/^Bearer\s+/i,''),hash=await digest(raw);
    const pair=await env.DB.prepare('SELECT * FROM scanner_pairs WHERE scanner_token_hash=? AND expires_at>?').bind(hash,Date.now()).first();
    if(!raw||!pair)return json({error:'Scanner belum terhubung atau pairing sudah berakhir.'},401);
    const barcode=String(b.barcode||'').trim();
    if(!/^[A-Za-z0-9-]{4,32}$/.test(barcode))return json({error:'Barcode tidak valid.'},400);
    await env.DB.prepare('INSERT INTO scanner_events(pair_id,barcode) VALUES(?,?)').bind(pair.id,barcode).run();
    return json({ok:true,received:true});
   }
   const u=await auth(req,env);if(!u)return json({error:'Sesi berakhir. Silakan login kembali.'},401);
   if(path==='/api/scanner/pair'&&req.method==='POST'){
    if(!['cashier','applicator','owner','admin','manager'].includes(u.role))return json({error:'Akun tidak diizinkan menghubungkan scanner.'},403);
    const b=await body(req),branch=['owner','applicator'].includes(u.role)?Number(b.branch_id||u.branch_id):Number(u.branch_id);
    if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);
    const code=String(Math.floor(100000+Math.random()*900000));
    await env.DB.prepare('DELETE FROM scanner_events WHERE pair_id IN (SELECT id FROM scanner_pairs WHERE user_id=? OR expires_at<=?)').bind(u.id,Date.now()).run();
    await env.DB.prepare('DELETE FROM scanner_pairs WHERE user_id=? OR expires_at<=?').bind(u.id,Date.now()).run();
    const result=await env.DB.prepare('INSERT INTO scanner_pairs(code,user_id,branch_id,expires_at) VALUES(?,?,?,?)').bind(code,u.id,branch,Date.now()+5*60*1000).run();
    return json({ok:true,code,pair_id:result.meta.last_row_id,expires_in:300});
   }
   if(path==='/api/scanner/events'&&req.method==='GET'){
    if(!['cashier','applicator','owner','admin','manager'].includes(u.role))return json({error:'Akun tidak diizinkan mengambil hasil scan.'},403);
    const pair=await env.DB.prepare('SELECT id FROM scanner_pairs WHERE user_id=? AND expires_at>? ORDER BY id DESC LIMIT 1').bind(u.id,Date.now()).first();
    if(!pair)return json({events:[],paired:false});
    const rows=await env.DB.prepare('SELECT id,barcode FROM scanner_events WHERE pair_id=? AND consumed=0 ORDER BY id LIMIT 20').bind(pair.id).all();
    if(rows.results.length)await env.DB.prepare('UPDATE scanner_events SET consumed=1 WHERE pair_id=? AND consumed=0').bind(pair.id).run();
    return json({events:rows.results,paired:true});
   }
   if(path==='/api/logout'&&req.method==='POST'){const raw=req.headers.get('authorization')?.replace(/^Bearer\s+/i,'');if(raw){const h=await digest(raw);await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(h).run();await env.DB.prepare('DELETE FROM applicator_sessions WHERE token_hash=?').bind(h).run();}return json({ok:true});}
   if(path==='/api/me')return json({user:{id:u.id,name:u.name,username:u.username,role:u.role,role_label:roleLabel(u.role),branch_id:u.branch_id}});
   if(path==='/api/branches'&&req.method==='GET'){const rows=await env.DB.prepare(['owner','applicator'].includes(u.role)?'SELECT * FROM branches WHERE active=1 ORDER BY id':'SELECT * FROM branches WHERE id=? AND active=1').bind(...(['owner','applicator'].includes(u.role)?[]:[u.branch_id])).all();return json({branches:rows.results});}
   const branchDelete=path.match(/^\/api\/branches\/(\d+)$/);
   if(branchDelete&&req.method==='DELETE'){
    if(!['owner','applicator'].includes(u.role))return json({error:'Hanya Owner atau Aplikator yang dapat menghapus cabang.'},403);
    const id=Number(branchDelete[1]);
    if(!Number.isSafeInteger(id)||id<=0)return json({error:'ID cabang tidak valid.'},400);
    const branch=await env.DB.prepare('SELECT id,name FROM branches WHERE id=? AND active=1').bind(id).first();
    if(!branch)return json({error:'Cabang tidak ditemukan atau sudah dihapus.'},404);
    const count=await env.DB.prepare('SELECT COUNT(*) total FROM branches WHERE active=1').first();
    if(Number(count.total)<=1)return json({error:'Cabang terakhir tidak boleh dihapus.'},400);
    await env.DB.prepare('UPDATE branches SET active=0 WHERE id=?').bind(id).run();
    await log(env.DB,u,'DELETE_BRANCH',branch.name+' (dinonaktifkan)');
    return json({ok:true,message:'Cabang berhasil dihapus dari daftar aktif.'});
   }
   if(path==='/api/branches'&&req.method==='POST'){
    if(!['owner','applicator'].includes(u.role))return json({error:'Hanya Owner atau Aplikator yang dapat menambah cabang.'},403);const b=await body(req);if(!b.name)return json({error:'Nama cabang wajib diisi.'},400);
    const r=await env.DB.prepare('INSERT INTO branches(name,address) VALUES(?,?)').bind(b.name,b.address||'').run();await log(env.DB,u,'CREATE_BRANCH',b.name);return json({ok:true,id:r.meta.last_row_id});
   }
   if(path==='/api/users'&&req.method==='GET'){
    if(!canManageUsers(u))return json({error:'Tidak memiliki izin.'},403);const top=['owner','applicator'].includes(u.role);
    const rows=await env.DB.prepare(top?'SELECT id,name,username,role,branch_id,active FROM users ORDER BY id DESC':"SELECT id,name,username,role,branch_id,active FROM users WHERE branch_id=? AND role!='owner' ORDER BY id DESC").bind(...(top?[]:[u.branch_id])).all();
    const apps=top?await env.DB.prepare("SELECT id,name,username,'applicator' role,NULL branch_id,active FROM applicators ORDER BY id DESC").all():{results:[]};
    return json({users:[...rows.results,...apps.results.map(x=>({...x,id:'A-'+x.id}))]});
   }
   if(path==='/api/users'&&req.method==='POST'){
    if(!canManageUsers(u))return json({error:'Tidak memiliki izin.'},403);const b=await body(req);if(!b.name||!b.username||!b.password||String(b.password).length<2)return json({error:'Data akun belum lengkap atau kata sandi kurang dari 2 karakter.'},400);
    const role=['applicator','owner','admin','manager','cashier'].includes(b.role)?b.role:'cashier';
    if(role==='applicator'){if(!['owner','applicator'].includes(u.role))return json({error:'Hanya Owner atau Aplikator yang dapat membuat akun Aplikator.'},403);await env.DB.prepare('INSERT INTO applicators(name,username,password_hash) VALUES(?,?,?)').bind(b.name,b.username,await hashPassword(b.password)).run();await log(env.DB,u,'CREATE_APPLICATOR',b.username);return json({ok:true});}
    if(role==='owner'&&!['owner','applicator'].includes(u.role))return json({error:'Tidak memiliki izin membuat Owner.'},403);
    const branch=['owner','applicator'].includes(u.role)?Number(b.branch_id||u.branch_id):u.branch_id;if(!allowedBranch(u,branch))return json({error:'Cabang tidak diizinkan.'},403);
    await env.DB.prepare('INSERT INTO users(name,username,password_hash,role,branch_id) VALUES(?,?,?,?,?)').bind(b.name,b.username,await hashPassword(b.password),role,branch).run();await log(env.DB,u,'CREATE_USER',b.username+' / '+role);return json({ok:true});
   }
   if(path.startsWith('/api/users/')&&(req.method==='PUT'||req.method==='DELETE'||req.method==='POST')){
    if(!['applicator','owner','admin'].includes(u.role))return json({error:'Tidak memiliki izin.'},403);const rawId=path.split('/').pop(),isApp=rawId.startsWith('A-'),id=Number(isApp?rawId.slice(2):rawId);if(!Number.isInteger(id)||id<1)return json({error:'Akun tidak valid.'},400);if(isApp&&!['applicator','owner'].includes(u.role))return json({error:'Tidak memiliki izin.'},403);
    if(req.method==='POST'&&path.endsWith('/reset-password')){const b=await body(req);if(!b.password||String(b.password).length<2)return json({error:'Kata sandi minimal 2 karakter.'},400);if(isApp){if(!['applicator','owner'].includes(u.role))return json({error:'Hanya Aplikator atau Owner yang dapat mereset kata sandi Aplikator.'},403);const target=await env.DB.prepare('SELECT id,username FROM applicators WHERE id=? AND active=1').bind(id).first();if(!target)return json({error:'Akun Aplikator tidak ditemukan atau nonaktif.'},404);await env.DB.prepare('UPDATE applicators SET password_hash=? WHERE id=?').bind(await hashPassword(String(b.password)),id).run();await env.DB.prepare('DELETE FROM applicator_sessions WHERE applicator_id=?').bind(id).run();}else{const target=await env.DB.prepare('SELECT * FROM users WHERE id=? AND active=1').bind(id).first();if(!target)return json({error:'Akun tidak ditemukan atau nonaktif.'},404);if(!allowedBranch(u,target.branch_id)||(target.role==='owner'&&!['applicator','owner'].includes(u.role)))return json({error:'Tidak memiliki izin mereset akun ini.'},403);await env.DB.prepare('UPDATE users SET password_hash=? WHERE id=?').bind(await hashPassword(String(b.password)),id).run();await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(id).run();}await log(env.DB,u,'RESET_PASSWORD',rawId);return json({ok:true,message:'Kata sandi berhasil direset.'});}
    if(req.method==='DELETE'){if(isApp){const n=await env.DB.prepare('SELECT COUNT(*) n FROM applicators WHERE active=1').first();if(Number(n.n)<=1)return json({error:'Minimal harus ada satu akun Aplikator aktif.'},400);await env.DB.prepare('DELETE FROM applicator_sessions WHERE applicator_id=?').bind(id).run();await env.DB.prepare('DELETE FROM applicators WHERE id=?').bind(id).run();}else{const target=await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();if(!target)return json({error:'Akun tidak ditemukan.'},404);if(target.role==='owner'&&!['applicator','owner'].includes(u.role))return json({error:'Hanya Aplikator yang dapat menghapus Owner.'},403);if(!allowedBranch(u,target.branch_id))return json({error:'Akses cabang ditolak.'},403);if(target.id===u.id&&u.role!=='applicator')return json({error:'Tidak dapat menghapus akun yang sedang digunakan.'},400);await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(id).run();await env.DB.prepare('DELETE FROM users WHERE id=?').bind(id).run();}await log(env.DB,u,'DELETE_USER',rawId);return json({ok:true});}
    const b=await body(req);if(!b.name||!b.username)return json({error:'Nama dan username wajib diisi.'},400);if(b.password&&String(b.password).length<2)return json({error:'Kata sandi minimal 2 karakter.'},400);
    if(isApp){if(!['applicator','owner'].includes(u.role))return json({error:'Tidak memiliki izin.'},403);await env.DB.prepare("UPDATE applicators SET name=?,username=?,password_hash=CASE WHEN ?='' THEN password_hash ELSE ? END,active=? WHERE id=?").bind(b.name,b.username,b.password||'',b.password?await hashPassword(b.password):'',b.active===false?0:1,id).run();}
    else{const target=await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();if(!target)return json({error:'Akun tidak ditemukan.'},404);if(!allowedBranch(u,target.branch_id)||(target.role==='owner'&&!['applicator','owner'].includes(u.role)))return json({error:'Tidak memiliki izin mengubah akun ini.'},403);if(b.role==='owner'&&!['applicator','owner'].includes(u.role))return json({error:'Hanya Aplikator atau Owner yang dapat memberikan peran Owner.'},403);const role=['owner','admin','manager','cashier'].includes(b.role)?b.role:target.role;const branch=['applicator','owner'].includes(u.role)?Number(b.branch_id||target.branch_id):target.branch_id;await env.DB.prepare("UPDATE users SET name=?,username=?,role=?,branch_id=?,active=?,password_hash=CASE WHEN ?='' THEN password_hash ELSE ? END WHERE id=?").bind(b.name,b.username,role,branch,b.active===false?0:1,b.password||'',b.password?await hashPassword(b.password):'',id).run();}
    await log(env.DB,u,'UPDATE_USER',rawId);return json({ok:true});
   }
   if(path==='/api/barcode-lookup'&&req.method==='GET'){
    const code=String(url.searchParams.get('code')||'').trim(),branch=Number(url.searchParams.get('branch'));
    if(!/^\d{8,14}$/.test(code))return json({error:'Barcode harus 8–14 digit.'},400);
    if(!Number.isInteger(branch)||branch<1||!allowedBranch(u,branch))return json({error:'Pilih cabang yang dapat diakses akun Anda.'},400);
    const cached=await env.DB.prepare('SELECT id,name,barcode,price,cost,stock FROM products WHERE barcode=? AND branch_id=? AND active=1 ORDER BY id LIMIT 1').bind(code,branch).first();
    if(cached)return json({found:true,source:'database',product:cached});
    const catalogs=['world.openfoodfacts.org','world.openproductsfacts.org','world.openbeautyfacts.org'];
    for(const host of catalogs){
     try{
      const response=await fetch('https://'+host+'/api/v2/product/'+encodeURIComponent(code)+'.json',{headers:{'User-Agent':'CFH-Digital-Mart-Stock-App/1.0'}});
      if(!response.ok)continue;
      const data=await response.json(),p=data.product||{};
      const name=p.product_name||p.product_name_id||p.generic_name||p.product_name_en||'';
      if(data.status===1&&name)return json({found:true,source:host,product:{name,barcode:code,brand:p.brands||'',category:p.categories_tags?.[0]?.replace(/^[a-z]{2}:/,'')||'',image:p.image_front_small_url||p.image_url||''}});
     }catch(e){}
    }
    return json({found:false,source:'public-catalogs',warning:'Barcode belum ditemukan pada katalog publik.'});
   }
   if(path==='/api/stock-in'&&req.method==='POST'){
    if(!['applicator','owner','admin','manager'].includes(u.role))return json({error:'Akun ini tidak memiliki izin menambah stok.'},403);
    const b=await body(req),barcode=String(b.barcode||'').trim(),name=String(b.name||'').trim(),qty=Math.floor(Number(b.quantity)),price=Math.max(0,Math.floor(Number(b.price)||0)),cost=Math.max(0,Math.floor(Number(b.cost)||0)),branch=['applicator','owner'].includes(u.role)?Number(b.branch_id||u.branch_id):Number(u.branch_id);
    if(!/^\d{8,14}$/.test(barcode)||!name||!Number.isSafeInteger(qty)||qty<1||qty>100000)return json({error:'Barcode, nama produk, dan jumlah stok harus diisi dengan benar.'},400);
    if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);
    const existing=await env.DB.prepare('SELECT id,name,stock FROM products WHERE barcode=? AND branch_id=? AND active=1 ORDER BY id LIMIT 1').bind(barcode,branch).first();
    if(existing){
     await env.DB.prepare('UPDATE products SET stock=stock+?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(qty,existing.id).run();
     await log(env.DB,u,'STOCK_IN',existing.name+' / +'+qty+' (barcode '+barcode+')');
     const updated=await env.DB.prepare('SELECT id,name,barcode,stock FROM products WHERE id=?').bind(existing.id).first();
     return json({ok:true,created:false,product:updated,added:qty});
    }
    if(price<=0)return json({error:'Produk baru wajib memiliki harga jual lebih dari 0.'},400);
    const result=await env.DB.prepare('INSERT INTO products(name,sku,barcode,price,cost,stock,branch_id) VALUES(?,?,?,?,?,?,?)').bind(name,barcode,barcode,price,cost,qty,branch).run();
    await log(env.DB,u,'CREATE_PRODUCT_STOCK_IN',name+' / '+qty+' (barcode '+barcode+')');
    return json({ok:true,created:true,product:{id:result.meta.last_row_id,name,barcode,stock:qty},added:qty});
   }
   if(path==='/api/products'&&req.method==='GET'){
    const branch=url.searchParams.get('branch')||u.branch_id;if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);
    const rows=await env.DB.prepare('SELECT p.*,c.name category FROM products p LEFT JOIN categories c ON c.id=p.category_id WHERE p.branch_id=? AND p.active=1 ORDER BY p.name').bind(branch).all();return json({products:rows.results});
   }
   if(path==='/api/products'&&req.method==='POST'){
    if(!['applicator','owner','admin','manager'].includes(u.role))return json({error:'Kasir tidak dapat mengubah produk.'},403);const b=await body(req),branch=['owner','applicator'].includes(u.role)?Number(b.branch_id||u.branch_id):u.branch_id;if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);if(!b.name||Number(b.price)<0)return json({error:'Nama dan harga produk wajib benar.'},400);
    await env.DB.prepare('INSERT INTO products(name,sku,barcode,price,cost,stock,branch_id) VALUES(?,?,?,?,?,?,?)').bind(b.name,b.sku||'',b.barcode||'',Number(b.price)||0,Number(b.cost)||0,Number(b.stock)||0,branch).run();await log(env.DB,u,'CREATE_PRODUCT',b.name);return json({ok:true});
   }
   if(path==='/api/customer-orders'&&req.method==='GET'){
    if(!['applicator','owner','admin','manager'].includes(u.role))return json({error:'Tidak memiliki izin melihat pesanan pelanggan.'},403);
    const branch=url.searchParams.get('branch')||u.branch_id;if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);
    const rows=await env.DB.prepare("SELECT o.*,b.name branch_name,c.name customer_name,c.phone customer_phone FROM customer_orders o JOIN branches b ON b.id=o.branch_id JOIN customers c ON c.id=o.customer_id WHERE o.branch_id=? ORDER BY CASE o.status WHEN 'menunggu' THEN 0 WHEN 'diproses' THEN 1 ELSE 2 END,o.id DESC LIMIT 200").bind(branch).all();
    const orders=[];for(const o of rows.results){const items=await env.DB.prepare('SELECT product_name,price,quantity,line_total FROM customer_order_items WHERE order_id=? ORDER BY id').bind(o.id).all();orders.push({...o,items:items.results});}
    return json({orders});
   }
   const customerOrderMatch=path.match(/^\/api\/customer-orders\/(\d+)$/);
   if(customerOrderMatch&&req.method==='PUT'){
    if(!['applicator','owner','admin','manager'].includes(u.role))return json({error:'Tidak memiliki izin mengubah pesanan pelanggan.'},403);
    const id=Number(customerOrderMatch[1]),b=await body(req),status=String(b.status||'');
    if(!['menunggu','diproses','selesai','dibatalkan'].includes(status))return json({error:'Status pesanan tidak valid.'},400);
    const order=await env.DB.prepare('SELECT * FROM customer_orders WHERE id=?').bind(id).first();if(!order)return json({error:'Pesanan tidak ditemukan.'},404);
    if(!allowedBranch(u,order.branch_id))return json({error:'Akses cabang ditolak.'},403);
    if(order.status==='selesai'||order.status==='dibatalkan')return json({error:'Pesanan yang sudah selesai atau dibatalkan tidak dapat diubah.'},400);
    await env.DB.prepare('UPDATE customer_orders SET status=? WHERE id=?').bind(status,id).run();
    await log(env.DB,u,'UPDATE_CUSTOMER_ORDER','Pesanan pelanggan #'+id+' menjadi '+status);
    return json({ok:true,id,status});
   }
   const productMatch=path.match(/^\/api\/products\/(\d+)$/);
   if(productMatch&&req.method==='PUT'){
    if(!['applicator','owner','admin','manager'].includes(u.role))return json({error:'Tidak memiliki izin mengubah produk.'},403);
    const id=Number(productMatch[1]),b=await body(req),price=Number(b.price),stockAdd=Number(b.stock_add);
    if(!Number.isSafeInteger(price)||price<=0)return json({error:'Harga jual harus lebih dari 0.'},400);
    if(!Number.isSafeInteger(stockAdd)||stockAdd<1)return json({error:'Jumlah tambahan stok harus minimal 1.'},400);
    const p=await env.DB.prepare('SELECT id,name,branch_id,stock FROM products WHERE id=? AND active=1').bind(id).first();
    if(!p||!allowedBranch(u,p.branch_id))return json({error:'Produk tidak ditemukan atau akses cabang ditolak.'},404);
    await env.DB.prepare('UPDATE products SET price=?,stock=stock+?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(price,stockAdd,id).run();
    const newStock=Number(p.stock)+stockAdd;
    await log(env.DB,u,'ADD_PRODUCT_STOCK',p.name+' / harga jual Rp '+price+' / stok masuk '+stockAdd+' / stok akhir '+newStock);
    return json({ok:true,id,price,stock:newStock,stock_added:stockAdd});
   }

   if(path.startsWith('/api/products/')&&req.method==='DELETE'){
    if(!['owner','admin','manager'].includes(u.role))return json({error:'Tidak memiliki izin.'},403);const id=Number(path.split('/').pop()),p=await env.DB.prepare('SELECT * FROM products WHERE id=?').bind(id).first();if(!p||!allowedBranch(u,p.branch_id))return json({error:'Produk tidak ditemukan.'},404);await env.DB.prepare('UPDATE products SET active=0 WHERE id=?').bind(id).run();return json({ok:true});
   }
   if(path==='/api/checkout'&&req.method==='POST'){
    const b=await body(req),branch=u.role==='owner'?Number(b.branch_id||u.branch_id):u.branch_id;if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);if(!Array.isArray(b.items)||!b.items.length)return json({error:'Keranjang masih kosong.'},400);
    let subtotal=0,lines=[];for(const it of b.items){const p=await env.DB.prepare('SELECT * FROM products WHERE id=? AND branch_id=? AND active=1').bind(Number(it.id),branch).first();const qty=Math.max(1,Math.floor(Number(it.quantity)||1));if(!p||p.stock<qty)return json({error:'Stok tidak cukup untuk '+(p?.name||'produk')},400);subtotal+=p.price*qty;lines.push({p,qty,total:p.price*qty});}
    const discount=Math.max(0,Math.min(subtotal,Number(b.discount)||0)),total=subtotal-discount,paid=Number(b.paid)||0;if(paid<total)return json({error:'Uang pembayaran kurang.'},400);
    const seq=await env.DB.prepare("SELECT COALESCE(MAX(CAST(SUBSTR(invoice,5) AS INTEGER)),0)+1 n FROM transactions WHERE invoice GLOB 'CFH-[0-9][0-9]*'").first();const invoice='CFH-'+String(seq.n).padStart(6,'0');const r=await env.DB.prepare('INSERT INTO transactions(invoice,branch_id,cashier_id,subtotal,discount,total,paid,change_amount,payment_method) VALUES(?,?,?,?,?,?,?,?,?)').bind(invoice,branch,u.id,subtotal,discount,total,paid,paid-total,b.payment_method||'Tunai').run();
    for(const x of lines){await env.DB.prepare('INSERT INTO transaction_items(transaction_id,product_id,product_name,price,quantity,cost,line_total) VALUES(?,?,?,?,?,?,?)').bind(r.meta.last_row_id,x.p.id,x.p.name,x.p.price,x.qty,x.p.cost,x.total).run();await env.DB.prepare('UPDATE products SET stock=stock-?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(x.qty,x.p.id).run();}
    await log(env.DB,u,'CHECKOUT',invoice);return json({ok:true,invoice,total,change:paid-total});
   }
   if(path.startsWith('/api/transactions/')&&req.method==='DELETE'){
    if(u.role!=='applicator')return json({error:'Hanya Aplikator yang dapat menghapus pesanan.'},403);
    const id=Number(path.split('/').pop());if(!Number.isSafeInteger(id)||id<=0)return json({error:'ID pesanan tidak valid.'},400);
    const tx=await env.DB.prepare('SELECT * FROM transactions WHERE id=?').bind(id).first();if(!tx)return json({error:'Pesanan tidak ditemukan.'},404);
    const items=await env.DB.prepare('SELECT product_id,quantity FROM transaction_items WHERE transaction_id=?').bind(id).all();
    for(const item of items.results){if(item.product_id!==null)await env.DB.prepare('UPDATE products SET stock=stock+?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(item.quantity,item.product_id).run();}
    await env.DB.prepare('DELETE FROM transaction_items WHERE transaction_id=?').bind(id).run();
    await env.DB.prepare('DELETE FROM transactions WHERE id=?').bind(id).run();
    await log(env.DB,u,'DELETE_TRANSACTION',tx.invoice);
    return json({ok:true,invoice:tx.invoice,message:'Pesanan dihapus dan stok dikembalikan.'});
   }
   if(path==='/api/transactions'&&req.method==='GET'){
    const branch=url.searchParams.get('branch')||u.branch_id;if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);
    const rows=await env.DB.prepare('SELECT t.*,u.name cashier FROM transactions t LEFT JOIN users u ON u.id=t.cashier_id WHERE t.branch_id=? ORDER BY t.id DESC LIMIT 100').bind(branch).all();return json({transactions:rows.results});
   }
   if(path==='/api/dashboard'){
    const branch=url.searchParams.get('branch')||u.branch_id;if(!allowedBranch(u,branch))return json({error:'Akses cabang ditolak.'},403);
    const today=await env.DB.prepare("SELECT COUNT(*) count,COALESCE(SUM(total),0) revenue,COALESCE(SUM(total-(SELECT COALESCE(SUM(ti.cost*ti.quantity),0) FROM transaction_items ti WHERE ti.transaction_id=transactions.id)),0) profit FROM transactions WHERE branch_id=? AND status='completed' AND date(created_at)=date('now','localtime')").bind(branch).first();
    const stock=await env.DB.prepare('SELECT COUNT(*) count,COALESCE(SUM(stock),0) units FROM products WHERE branch_id=? AND active=1').bind(branch).first();
    const recent=await env.DB.prepare('SELECT invoice,total,payment_method,created_at FROM transactions WHERE branch_id=? ORDER BY id DESC LIMIT 6').bind(branch).all();
    return json({today,stock,recent:recent.results});
   }
   if(path==='/api/logs'&&req.method==='GET'){if(!['applicator','owner','admin'].includes(u.role))return json({error:'Tidak memiliki izin.'},403);const rows=await env.DB.prepare(['applicator','owner'].includes(u.role)?'SELECT l.*,u.name user_name FROM activity_logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 100':'SELECT l.*,u.name user_name FROM activity_logs l LEFT JOIN users u ON u.id=l.user_id WHERE l.branch_id=? ORDER BY l.id DESC LIMIT 100').bind(...(['applicator','owner'].includes(u.role)?[]:[u.branch_id])).all();return json({logs:rows.results});}
   return json({error:'Endpoint tidak ditemukan.'},404);
  }catch(e){return json({error:'Kesalahan server: '+e.message},500);}
 }
};