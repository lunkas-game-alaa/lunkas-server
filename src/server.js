// Lunkas online server (stage 13).
// Presence + movement + chat, party invites, guild name + guild chat,
// PvP duel relay inside the arena (region 16) when both players raised
// the duel flag, plus accounts + server character save: register/login
// with scrypt-hashed passwords (Node crypto, per-account salt, never
// logged or stored in plain text), session tokens, and one character
// snapshot per account in a JSON file store (Server~/data/accounts.json,
// override with LUNKAS_DATA_FILE). The JSON store is a local foundation,
// NOT a production database, and this server is local/LAN only - not
// deployed or public. Snapshot numbers are client-reported and only
// clamped/sanitized here, not trusted server combat/loot.
// Run: npm install && npm start
// Players connect from the game (key O) to ws://<this-machine>:8080.
import { WebSocketServer } from 'ws';
import { createServer } from 'node:http';
import { scryptSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, renameSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const port = process.env.PORT || 8080;
const httpServer = createServer((req,res)=>{res.writeHead(200,{'Content-Type':'text/plain'});res.end('Lunkas server online');});
const wss = new WebSocketServer({ server: httpServer });
httpServer.listen(port, ()=>console.log('Lunkas server listening on '+port));
const players = new Map();
let nextId = 1;
let nextParty = 1;

const HEROES = new Set(['akhenaton', 'ramses', 'nefertari']);
const ARENA_REGION = 16;
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, Number(v) || 0));
const pub = p => ({
  id: p.id, name: p.name, hero: p.hero, level: p.level,
  region: p.region, x: p.x, y: p.y, z: p.z,
  party: p.party, guild: p.guild, pvp: p.pvp ? 1 : 0,
  hp: p.hp, maxHp: p.maxHp,
});


// ---- Accounts + character snapshots (stage 13) ----
const DATA_FILE = process.env.LUNKAS_DATA_FILE
  || join(dirname(fileURLToPath(import.meta.url)), '..', 'data', 'accounts.json');
let store = { accounts: {} };
try {
  if (existsSync(DATA_FILE)) {
    const parsed = JSON.parse(readFileSync(DATA_FILE, 'utf8'));
    if (parsed && typeof parsed.accounts === 'object') store = parsed;
  }
} catch (e) { console.log('account store unreadable, starting empty:', e.message); }
function saveStore() {
  mkdirSync(dirname(DATA_FILE), { recursive: true });
  const tmp = DATA_FILE + '.tmp';
  writeFileSync(tmp, JSON.stringify(store, null, 2));
  renameSync(tmp, DATA_FILE); // atomic-ish replace
}
const sessions = new Map(); // token -> { username, expires }
const USERNAME_RE = /^[A-Za-z0-9_-]{3,24}$/;
function hashPassword(password, salt) {
  return scryptSync(password, salt, 64).toString('hex');
}
function makeSession(username) {
  const token = randomBytes(32).toString('hex');
  sessions.set(token, { username, expires: Date.now() + 7 * 24 * 3600 * 1000 });
  return token;
}
function sessionUser(token) {
  const sess = sessions.get(String(token || ''));
  if (!sess) return null;
  if (sess.expires < Date.now()) { sessions.delete(token); return null; }
  return sess.username;
}
const cleanStr = (v, max) => String(v ?? '').slice(0, max);
function sanitizeCharacter(m) {
  return {
    hero: HEROES.has(m.hero) ? m.hero : 'akhenaton',
    name: cleanStr(m.name, 24).trim() || 'Player',
    level: Math.round(clamp(m.level, 1, 99)),
    xp: Math.round(clamp(m.xp, 0, 10000000)),
    gold: Math.round(clamp(m.gold, 0, 100000000)),
    region: Math.round(clamp(m.region, 0, ARENA_REGION)),
    bossMask: Math.round(clamp(m.bossMask, 0, 4095)),
    giftMask: Math.round(clamp(m.giftMask, 0, 4095)),
    guild: cleanStr(m.guild, 24).trim(),
    quests: cleanStr(m.quests, 400).replace(/[^0-9,]/g, ''),
    claimed: cleanStr(m.claimed, 200).replace(/[^0-9,]/g, ''),
    inventory: cleanStr(m.inventory, 2000).replace(/[^A-Za-z0-9_:,]/g, ''),
    equipped: cleanStr(m.equipped, 200).replace(/[^A-Za-z0-9_,]/g, ''),
    carryBonus: Math.round(clamp(m.carryBonus, 0, 1000)),
    updatedAt: new Date().toISOString(),
  };
}
function authOk(player, username) {
  const acct = store.accounts[username];
  player.account = username;
  send(player, {
    type: 'authOk', username, token: makeSession(username),
    character: acct.character || null,
  });
}

function send(p, obj) {
  if (p && p.ws.readyState === 1) p.ws.send(JSON.stringify(obj));
}
function broadcast(obj, except = null) {
  const s = JSON.stringify(obj);
  for (const [id, p] of players)
    if (id !== except && p.ws.readyState === 1) p.ws.send(s);
}
function system(p, text) { send(p, { type: 'system', text }); }

function partyMembers(partyId) {
  return [...players.values()].filter(p => p.party === partyId && partyId > 0);
}
function sendPartyUpdate(partyId) {
  if (!partyId) return;
  const members = partyMembers(partyId).map(p => ({
    id: p.id, name: p.name, level: p.level, hp: p.hp, maxHp: p.maxHp,
  }));
  for (const p of partyMembers(partyId))
    send(p, { type: 'partyUpdate', party: partyId, members });
}
function leaveParty(player, quiet = false) {
  const old = player.party;
  if (!old) return;
  player.party = 0;
  send(player, { type: 'partyUpdate', party: 0, members: [] });
  broadcast({ type: 'playerProfile', ...pub(player) }, player.id);
  if (!quiet) system(player, '* you left the party');
  // A party of one dissolves.
  const rest = partyMembers(old);
  if (rest.length === 1) {
    rest[0].party = 0;
    send(rest[0], { type: 'partyUpdate', party: 0, members: [] });
    system(rest[0], '* party disbanded');
    broadcast({ type: 'playerProfile', ...pub(rest[0]) }, rest[0].id);
  } else if (rest.length > 1) {
    sendPartyUpdate(old);
  }
}

wss.on('connection', ws => {
  const id = nextId++;
  const player = {
    id, ws, name: 'Player ' + id, hero: 'akhenaton', level: 1,
    region: 0, x: 0, y: 1.2, z: 0,
    party: 0, guild: '', pvp: false, hp: 1, maxHp: 1, lastPvpAt: 0,
    account: '', authFails: 0,
  };
  players.set(id, player);
  ws.send(JSON.stringify({
    type: 'welcome', id, players: [...players.values()].map(pub),
  }));
  broadcast({ type: 'playerJoined', ...pub(player) }, id);
  console.log('joined', id, 'online:', players.size);

  ws.on('message', raw => {
    let m;
    try { m = JSON.parse(raw); } catch { return; }
    if (m.type === 'register' || m.type === 'login') {
      const username = String(m.username || '').trim();
      const password = String(m.password || '');
      if (player.authFails >= 10) {
        send(player, { type: 'authError', text: 'too many failed attempts, reconnect' });
        return;
      }
      if (!USERNAME_RE.test(username) || password.length < 6 || password.length > 128) {
        player.authFails++;
        send(player, { type: 'authError', text: 'username 3-24 letters/numbers/_/- and password at least 6 characters' });
        return;
      }
      const key = username.toLowerCase();
      if (m.type === 'register') {
        if (store.accounts[key]) {
          player.authFails++;
          send(player, { type: 'authError', text: 'username already taken' });
          return;
        }
        const salt = randomBytes(16).toString('hex');
        store.accounts[key] = {
          username, salt, hash: hashPassword(password, salt),
          createdAt: new Date().toISOString(), character: null,
        };
        saveStore();
        console.log('account registered:', username);
        authOk(player, key);
      } else {
        const acct = store.accounts[key];
        const ok = acct && timingSafeEqual(
          Buffer.from(hashPassword(password, acct.salt), 'hex'),
          Buffer.from(acct.hash, 'hex'));
        if (!ok) {
          player.authFails++;
          send(player, { type: 'authError', text: 'wrong username or password' });
          return;
        }
        player.authFails = 0;
        console.log('account login:', acct.username);
        authOk(player, key);
      }
    } else if (m.type === 'logout') {
      sessions.delete(String(m.token || ''));
      player.account = '';
      send(player, { type: 'authOut' });
    } else if (m.type === 'saveCharacter') {
      const username = sessionUser(m.token);
      if (!username || !store.accounts[username]) {
        send(player, { type: 'authError', text: 'login first to save on the server' });
        return;
      }
      store.accounts[username].character = sanitizeCharacter(m);
      saveStore();
      send(player, { type: 'characterSaved', updatedAt: store.accounts[username].character.updatedAt });
    } else if (m.type === 'loadCharacter') {
      const username = sessionUser(m.token);
      if (!username || !store.accounts[username]) {
        send(player, { type: 'authError', text: 'login first to load from the server' });
        return;
      }
      send(player, { type: 'characterLoaded', character: store.accounts[username].character || null });
    } else if (m.type === 'move') {
      player.x = clamp(m.x, -6000, 6000);
      player.y = clamp(m.y, -50, 200);
      player.z = clamp(m.z, -500, 500);
      broadcast({
        type: 'playerMoved', id, x: player.x, y: player.y, z: player.z,
      }, id);
    } else if (m.type === 'chat') {
      const text = String(m.text || '').slice(0, 200).trim();
      if (text) broadcast({ type: 'chat', id, name: player.name, text });
    } else if (m.type === 'profile') {
      player.name = String(m.name || player.name).slice(0, 24) || player.name;
      if (HEROES.has(m.hero)) player.hero = m.hero;
      player.level = Math.round(clamp(m.level, 1, 99));
      player.region = Math.round(clamp(m.region, 0, ARENA_REGION));
      player.maxHp = Math.round(clamp(m.maxHp, 1, 100000)) || 1;
      player.hp = Math.round(clamp(m.hp, 0, player.maxHp));
      if (typeof m.guild === 'string')
        player.guild = m.guild.slice(0, 24).trim();
      broadcast({ type: 'playerProfile', ...pub(player) }, id);
      if (player.party) sendPartyUpdate(player.party);
    } else if (m.type === 'partyInvite') {
      const target = players.get(Math.round(Number(m.to) || 0));
      if (!target || target.id === id) return;
      if (target.party && target.party === player.party) {
        system(player, '* ' + target.name + ' is already in your party');
        return;
      }
      send(target, { type: 'partyInvite', from: id, name: player.name });
      system(player, '* party invite sent to ' + target.name);
    } else if (m.type === 'partyAccept') {
      const inviter = players.get(Math.round(Number(m.from) || 0));
      if (!inviter || inviter.id === id) return;
      if (player.party && player.party !== inviter.party)
        leaveParty(player, true);
      if (!inviter.party) inviter.party = nextParty++;
      player.party = inviter.party;
      sendPartyUpdate(player.party);
      broadcast({ type: 'playerProfile', ...pub(player) }, id);
      broadcast({ type: 'playerProfile', ...pub(inviter) }, inviter.id);
      for (const p of partyMembers(player.party))
        system(p, '* ' + player.name + ' joined the party');
    } else if (m.type === 'partyDecline') {
      const inviter = players.get(Math.round(Number(m.from) || 0));
      if (inviter) system(inviter, '* ' + player.name + ' declined the party invite');
    } else if (m.type === 'partyLeave') {
      leaveParty(player);
    } else if (m.type === 'guildSet') {
      player.guild = String(m.guild || '').slice(0, 24).trim();
      broadcast({ type: 'playerProfile', ...pub(player) }, id);
      system(player, player.guild
        ? '* guild set to [' + player.guild + ']'
        : '* you left your guild');
    } else if (m.type === 'guildChat') {
      const text = String(m.text || '').slice(0, 200).trim();
      if (!text || !player.guild) return;
      for (const p of players.values())
        if (p.guild === player.guild)
          send(p, {
            type: 'guildChat', id, name: player.name,
            guild: player.guild, text,
          });
    } else if (m.type === 'pvpFlag') {
      player.pvp = !!m.on;
      broadcast({ type: 'playerProfile', ...pub(player) }, id);
      system(player, player.pvp
        ? '* duel flag ON - you can fight flagged players in the PvP arena'
        : '* duel flag OFF');
    } else if (m.type === 'pvpHit') {
      const target = players.get(Math.round(Number(m.to) || 0));
      const now = Date.now();
      if (!target || target.id === id) return;
      if (now - player.lastPvpAt < 350) return; // basic rate limit
      const dist = Math.hypot(player.x - target.x, player.z - target.z);
      if (player.region !== ARENA_REGION || target.region !== ARENA_REGION
          || !player.pvp || !target.pvp || dist > 14) {
        system(player, '* PvP only in the arena with both duel flags ON');
        return;
      }
      player.lastPvpAt = now;
      const damage = Math.round(clamp(m.damage, 1, 120));
      send(target, { type: 'pvpHit', from: id, name: player.name, damage });
      system(player, '* you hit ' + target.name + ' for ' + damage);
    }
  });

  ws.on('close', () => {
    const party = player.party;
    players.delete(id);
    broadcast({ type: 'playerLeft', id });
    if (party) {
      const rest = partyMembers(party);
      if (rest.length === 1) {
        rest[0].party = 0;
        send(rest[0], { type: 'partyUpdate', party: 0, members: [] });
        system(rest[0], '* party disbanded');
      } else if (rest.length > 1) sendPartyUpdate(party);
    }
    console.log('left', id, 'online:', players.size);
  });
  ws.on('error', () => {});
});

console.log('Lunkas server listening on ws://0.0.0.0:' + port);
