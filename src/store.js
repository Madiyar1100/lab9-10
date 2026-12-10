const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {bcrypt} = require('./auth');
function openStore(dir) {
  fs.mkdirSync(dir,{recursive:true});
  const file=path.join(dir,'db.json');
  const secretFile=path.join(dir,'jwt.key');
  if (!fs.existsSync(secretFile)) fs.writeFileSync(secretFile,crypto.randomBytes(48).toString('hex'),{mode:0o600});
  const secret=fs.readFileSync(secretFile,'utf8').trim();
  let db;
  function save() { fs.writeFileSync(file+'.tmp',JSON.stringify(db,null,2),{mode:0o600}); fs.renameSync(file+'.tmp',file); }
  if (fs.existsSync(file)) db=JSON.parse(fs.readFileSync(file,'utf8'));
  else {
    const seeds=[['Keyboard K87','Аксессуары',24990,'Механическая клавиатура с компактным корпусом.'],['Studio Headphones','Аудио',32990,'Наушники для музыки и работы.'],['Display 24','Мониторы',75990,'IPS-монитор для учёбы и работы.'],['Wireless Mouse','Аксессуары',11990,'Беспроводная мышь с тихими кнопками.'],['USB-C Hub','Аксессуары',15990,'Компактный адаптер для ноутбука.'],['Portable Speaker','Аудио',19990,'Портативная колонка для дома и поездок.']];
    db={users:[{id:crypto.randomUUID(),name:'Администратор',email:'admin@techstore.kz',passwordHash:bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'Admin12345!',10),role:'admin'}],products:seeds.map(([name,category,price,description])=>({id:crypto.randomUUID(),name,category,price,description}))}; save();
  }
  return {db,secret,save};
}
module.exports={openStore};
