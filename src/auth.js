const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
function signPart(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest();
}
function issueToken(user, secret) {
  const now = Math.floor(Date.now()/1000);
  const body = `${encode({alg:'HS256',typ:'JWT'})}.${encode({sub:user.id,role:user.role,iat:now,exp:now+3600,iss:'techstore-lab'})}`;
  return `${body}.${signPart(body,secret).toString('base64url')}`;
}
function verifyToken(token, secret) {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some(p => !/^[A-Za-z0-9_-]+$/.test(p))) throw Error('Invalid JWT');
  const [header,payload,signature] = parts;
  const h = JSON.parse(Buffer.from(header,'base64url').toString());
  if (h.alg !== 'HS256' || h.typ !== 'JWT') throw Error('Invalid algorithm');
  const actual = Buffer.from(signature,'base64url');
  const expected = signPart(`${header}.${payload}`,secret);
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual,expected)) throw Error('Invalid signature');
  const p = JSON.parse(Buffer.from(payload,'base64url').toString());
  if (p.iss !== 'techstore-lab' || typeof p.sub !== 'string' || !Number.isInteger(p.exp) || p.exp <= Math.floor(Date.now()/1000)) throw Error('Expired or invalid JWT');
  return p;
}
const publicUser = ({id,name,email,role}) => ({id,name,email,role});
class HttpError extends Error { constructor(status,message) { super(message); this.status=status; } }
function authenticate(req, db, secret) {
  const match = /^Bearer ([^\s]+)$/i.exec(req.headers.authorization || '');
  if (!match) throw new HttpError(401,'Bearer token required');
  try {
    const claims = verifyToken(match[1],secret);
    const user = db.users.find(u=>u.id === claims.sub);
    if (!user) throw Error('Unknown user');
    req.user = publicUser(user); // authoritative role from server storage
  } catch { throw new HttpError(401,'Invalid or expired token'); }
}
function authorize(...roles) {
  return req => { if (!roles.includes(req.user?.role)) throw new HttpError(403,'Insufficient permissions'); };
}
module.exports = {bcrypt, issueToken, verifyToken, publicUser, HttpError, authenticate, authorize};
