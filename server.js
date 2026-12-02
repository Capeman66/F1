const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(express.json({ limit: "100kb" }));

const PORT = process.env.PORT || 3000;
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

const db = SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
  : null;

const authClient = SUPABASE_URL && SUPABASE_ANON_KEY
  ? createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      auth: {
        persistSession: false,
        autoRefreshToken: false
      }
    })
  : null;

function usernameToEmail(username) {
  return username.toLowerCase() + "@accounts.gridlinegp.invalid";
}

function validUsername(username) {
  return /^[a-zA-Z0-9_-]{3,16}$/.test(username);
}

function requireDatabase(req, res, next) {
  if (!db) {
    return res.status(503).json({
      error: "Supabase is niet correct ingesteld. Controleer je Render Environment Variables."
    });
  }
  next();
}

async function authenticate(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";

    if (!token || !db) {
      return res.status(401).json({ error: "Log eerst in." });
    }

    const { data, error } = await db.auth.getUser(token);

    if (error || !data.user) {
      return res.status(401).json({ error: "Je sessie is verlopen. Log opnieuw in." });
    }

    req.user = data.user;
    next();
  } catch (error) {
    console.error("AUTHENTICATION ERROR:", error);
    res.status(500).json({ error: "Authenticatie mislukt." });
  }
}

app.get("/config", (req, res) => {
  res.json({
    supabaseUrl: SUPABASE_URL || "",
    supabaseAnonKey: SUPABASE_ANON_KEY || ""
  });
});

app.get("/api/health", async (req, res) => {
  if (!db) {
    return res.status(503).json({
      online: false,
      message: "Supabase-configuratie ontbreekt."
    });
  }

  try {
    const { error } = await db.from("profiles").select("id").limit(1);

    if (error) {
      console.error("DATABASE HEALTH ERROR:", error);
      return res.status(503).json({
        online: false,
        message: error.message,
        code: error.code
      });
    }

    res.json({ online: true, message: "GRIDLINE GP database online." });
  } catch (error) {
    res.status(500).json({ online: false, message: error.message });
  }
});

/* ---------------- REGISTRATION ---------------- */

app.post("/api/register", requireDatabase, async (req, res) => {
  try {
    if (!authClient) {
      return res.status(503).json({ error: "Supabase Auth is niet ingesteld." });
    }

    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");

    if (!validUsername(username)) {
      return res.status(400).json({
        error: "Gebruikersnaam moet 3 tot 16 tekens bevatten. Gebruik letters, cijfers, _ of -."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: "Je wachtwoord moet minstens 8 tekens lang zijn."
      });
    }

    const normalized = username.toLowerCase();

    const { data: existing, error: lookupError } = await db
      .from("profiles")
      .select("id")
      .ilike("username", normalized)
      .limit(1)
      .maybeSingle();

    if (lookupError) {
      console.error("REGISTER USERNAME LOOKUP:", lookupError);

      return res.status(500).json({
        error: "Databasefout bij gebruikersnaamcontrole: " + lookupError.message,
        code: lookupError.code
      });
    }

    if (existing) {
      return res.status(409).json({
        error: "Deze gebruikersnaam is al bezet. Kies een andere."
      });
    }

    const internalEmail = usernameToEmail(normalized);

    const { data: created, error: createError } =
      await db.auth.admin.createUser({
        email: internalEmail,
        password,
        email_confirm: true,
        user_metadata: { username }
      });

    if (createError) {
      console.error("ACCOUNT CREATION:", createError);

      return res.status(400).json({
        error: "Account aanmaken is niet gelukt: " + createError.message
      });
    }

    const { error: profileError } = await db
      .from("profiles")
      .insert({
        id: created.user.id,
        username,
        coins: 500,
        xp: 0,
        level: 1
      });

    if (profileError) {
      console.error("PROFILE CREATION:", profileError);

      await db.auth.admin.deleteUser(created.user.id);

      if (profileError.code === "23505") {
        return res.status(409).json({
          error: "Deze gebruikersnaam is al bezet."
        });
      }

      return res.status(500).json({
        error: "Profiel aanmaken is niet gelukt: " + profileError.message
      });
    }

    const { data: login, error: loginError } =
      await authClient.auth.signInWithPassword({
        email: internalEmail,
        password
      });

    if (loginError || !login.session) {
      console.error("AUTO LOGIN:", loginError);

      return res.status(500).json({
        error: "Account is aangemaakt. Log nu in met je gebruikersnaam en wachtwoord."
      });
    }

    res.json({
      success: true,
      session: login.session
    });

  } catch (error) {
    console.error("REGISTER ERROR:", error);
    res.status(500).json({ error: "Registratie mislukt: " + error.message });
  }
});

/* ---------------- LOGIN ---------------- */

app.post("/api/login", requireDatabase, async (req, res) => {
  try {
    if (!authClient) {
      return res.status(503).json({ error: "Supabase Auth is niet ingesteld." });
    }

    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");

    if (!validUsername(username) || !password) {
      return res.status(400).json({
        error: "Vul een geldige gebruikersnaam en je wachtwoord in."
      });
    }

    const { data: profileData, error: profileError } = await db
      .from("profiles")
      .select("id,username")
      .ilike("username", username.toLowerCase())
      .limit(1)
      .maybeSingle();

    if (profileError) {
      console.error("LOGIN PROFILE LOOKUP:", profileError);

      return res.status(500).json({
        error: "Gebruikersnaam opzoeken is mislukt: " + profileError.message,
        code: profileError.code
      });
    }

    if (!profileData) {
      return res.status(401).json({
        error: "Gebruikersnaam of wachtwoord is onjuist."
      });
    }

    const { data: userData, error: userError } =
      await db.auth.admin.getUserById(profileData.id);

    if (userError || !userData.user?.email) {
      console.error("LOGIN AUTH USER:", userError);

      return res.status(401).json({
        error: "Bij dit profiel hoort geen geldig account."
      });
    }

    const { data, error } = await authClient.auth.signInWithPassword({
      email: userData.user.email,
      password
    });

    if (error || !data.session) {
      return res.status(401).json({
        error: "Gebruikersnaam of wachtwoord is onjuist."
      });
    }

    res.json({
      success: true,
      session: data.session
    });

  } catch (error) {
    console.error("LOGIN ERROR:", error);
    res.status(500).json({ error: "Inloggen is mislukt: " + error.message });
  }
});

/* ---------------- PROFILE ---------------- */

app.get("/api/profile", requireDatabase, authenticate, async (req, res) => {
  const { data, error } = await db
    .from("profiles")
    .select("*")
    .eq("id", req.user.id)
    .maybeSingle();

  if (error) {
    return res.status(500).json({ error: error.message });
  }

  if (!data) {
    return res.status(404).json({
      error: "Je spelersprofiel bestaat niet. Neem contact op met de beheerder."
    });
  }

  res.json(data);
});

/* ---------------- RACE RESULTS ---------------- */

app.post("/api/results", requireDatabase, authenticate, async (req, res) => {
  try {
    const body = req.body || [];

    const allowedTracks = [
      "Spa-Francorchamps", "Zolder", "Silverstone", "Monza",
      "Suzuka", "Baku", "COTA", "Sepang", "Las Vegas", "Singapore"
    ];

    const position = Number(body.position);
    const time = Number(body.time_seconds);
    const track = String(body.track || "");

    if (
      !allowedTracks.includes(track) ||
      !Number.isInteger(position) ||
      position < 1 ||
      position > 20 ||
      !Number.isFinite(time) ||
      time < 1 ||
      time > 7200
    ) {
      return res.status(400).json({ error: "Ongeldig race-resultaat." });
    }

    const pointsTable = [25, 18, 15, 12, 10, 8, 6, 4, 2, 1];
    const points = pointsTable[position - 1] || 0;
    const coins = position === 1 ? 100 : position <= 3 ? 60 : 25;
    const xp = position === 1 ? 150 : position <= 3 ? 100 : 50;

    const result = await db.from("race_results").insert({
      user_id: req.user.id,
      track,
      position,
      time_seconds: time,
      points,
      mode: String(body.mode || "singleplayer").slice(0, 20)
    });

    if (result.error) {
      return res.status(500).json({ error: result.error.message });
    }

    const { data: profile, error: profileError } = await db
      .from("profiles")
      .select("coins,xp,level")
      .eq("id", req.user.id)
      .single();

    if (profileError) {
      return res.status(500).json({ error: profileError.message });
    }

    const newCoins = Number(profile.coins || 0) + coins;
    const newXP = Number(profile.xp || 0) + xp;
    const newLevel = Math.floor(newXP / 500) + 1;

    const { error: updateError } = await db
      .from("profiles")
      .update({
        coins: newCoins,
        xp: newXP,
        level: newLevel
      })
      .eq("id", req.user.id);

    if (updateError) {
      return res.status(500).json({ error: updateError.message });
    }

    res.json({
      success: true,
      points,
      coinsEarned: coins,
      xpEarned: xp,
      coins: newCoins,
      xp: newXP,
      level: newLevel
    });

  } catch (error) {
    console.error("RESULT ERROR:", error);
    res.status(500).json({ error: "Resultaat opslaan is mislukt." });
  }
});

/* ---------------- LEADERBOARD ---------------- */

app.get("/api/leaderboard", requireDatabase, async (req, res) => {
  const { data, error } = await db
    .from("profiles")
    .select("username,level,coins,xp")
    .order("level", { ascending: false })
    .order("xp", { ascending: false })
    .limit(20);

  if (error) {
    console.error("LEADERBOARD ERROR:", error);
    return res.status(500).json({ error: error.message });
  }

  res.json(data || []);
});

/* ---------------- TOURNAMENTS ---------------- */

app.get("/api/tournaments", requireDatabase, async (req, res) => {
  const { data, error } = await db
    .from("tournaments")
    .select("*")
    .order("starts_at", { ascending: true });

  if (error) return res.status(500).json({ error: error.message });

  res.json(data || []);
  });

app.post(
  "/api/tournaments/:id/join",
  requireDatabase,
  authenticate,
  async (req, res) => {
    const id = req.params.id;

    const { data: tournament, error: tournamentError } = await db
      .from("tournaments")
      .select("*")
      .eq("id", id)
      .single();

    if (tournamentError || !tournament) {
      return res.status(404).json({ error: "Toernooi niet gevonden." });
    }

    const now = Date.now();
    const starts = new Date(tournament.starts_at).getTime();
    const ends = new Date(tournament.ends_at).getTime();

    if (now > ends) {
      return res.status(400).json({ error: "Dit toernooi is afgelopen." });
    }

    if (now >= starts) {
      return res.status(400).json({
        error: "Inschrijven kan alleen vóór de start."
      });
    }

    const { error } = await db.from("tournament_entries").upsert({
      tournament_id: id,
      user_id: req.user.id,
      points: 0,
      races: 0
    }, { onConflict: "tournament_id,user_id" });

    if (error) return res.status(500).json({ error: error.message });

    res.json({ success: true });
  }
);

app.get("/api/tournaments/:id/standings", requireDatabase, async (req, res) => {
  const { data, error } = await db
    .from("tournament_entries")
    .select("points,races,profiles(username,level)")
    .eq("tournament_id", req.params.id)
    .order("points", { ascending: false });

  if (error) return res.status(500).json({ error: error.message });

  res.json(data || []);
});

/* ---------------- GAME WEBSITE ---------------- */

app.get("/", (req, res) => {
res.send(String.raw`<!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GRIDLINE GP</title>

<style>
*{box-sizing:border-box}
:root{--red:#ed303b;--blue:#48a6ff;--panel:#0d1726ee}
body{margin:0;background:#080d16;color:white;font-family:Arial,sans-serif;overflow:hidden}
button,input,select{font:inherit}
button{cursor:pointer;border:0;border-radius:7px;padding:12px 18px;background:var(--red);color:white;font-weight:bold;transition:.2s}
button:hover{background:#ff525b;transform:translateY(-2px);box-shadow:0 7px 25px #ed303b55}
button:disabled{opacity:.6;cursor:wait;transform:none}
input,select{padding:12px;background:#1c2b40;color:white;border:1px solid #40516a;border-radius:6px;width:100%;margin:5px 0}
#three{position:fixed;inset:0;z-index:0}
#ui{position:fixed;inset:0;z-index:2;pointer-events:none}
#ui button,#ui input,#ui select,#ui .interactive{pointer-events:auto}
.panel{background:var(--panel);border:1px solid #40516a;border-radius:14px;padding:22px;box-shadow:0 15px 50px #0009;backdrop-filter:blur(15px)}
#login,#lobby,#raceHud,#tournamentPanel,#leaderPanel{display:none;position:absolute;inset:0}
#login,#lobby{align-items:center;justify-content:center}
#login{display:flex;background:radial-gradient(ellipse at 75% 40%,#1b4770aa,transparent 55%),linear-gradient(110deg,#050b15f5,#101f33bb)}
#login:before,#login:after{content:"";position:absolute;width:480px;height:480px;border:1px solid #4daeff22;border-radius:50%;animation:orbit 18s linear infinite}
#login:after{width:680px;height:680px;animation-duration:28s}
@keyframes orbit{to{transform:rotate(360deg)}}
#loginBox{position:relative;z-index:2;width:min(420px,92vw);animation:appear .7s ease}
@keyframes appear{from{opacity:0;transform:translateY(25px) scale(.97)}to{opacity:1;transform:none}}
.logo{font-size:52px;font-weight:1000;font-style:italic;letter-spacing:2px;text-shadow:0 0 25px #ffffff22}
.logo span{color:#f33;text-shadow:0 0 25px #ed303b88}
.kicker{color:#ff555d;letter-spacing:4px;font-size:12px;font-weight:bold}
.subtitle{color:#aab8ca;line-height:1.6}
.menuButton{display:block;width:100%;text-align:left;margin:8px 0;background:#192a40;border:1px solid #435671}
.menuButton:hover{background:#293e58}
.menuButton.primary{background:linear-gradient(100deg,#e82c3b,#ff5961);text-align:center}
.small{font-size:12px;color:#aab8ca}
#authInfo{min-height:20px;margin-top:8px;color:#ff9da3}
#lobby{background:linear-gradient(90deg,#050b15ee 0%,#07111d99 55%,transparent)}
#lobbyContent{width:min(540px,94vw);padding:30px;animation:appear .7s ease}
#garageCarName{font-size:20px;font-weight:bold;margin:10px 0;text-shadow:0 0 15px #fff5}
#raceHud{pointer-events:none}
#raceHud>*{position:absolute;background:#0b1421e8;padding:12px 16px;border:1px solid #40516a88;backdrop-filter:blur(8px)}
#leaveRaceBtn{top:15px;left:50%;transform:translateX(-50%);pointer-events:auto;background:#a91f2b;border:1px solid #ff6972;padding:10px 18px;z-index:5}
#leaveRaceBtn:hover{transform:translateX(-50%) translateY(-2px)}
#raceTop{top:15px;left:15px;border-left:4px solid var(--red)}
#raceSpeed{bottom:20px;right:20px;font-size:40px;font-weight:bold;text-shadow:0 0 20px #48a6ff}
#raceHelp{bottom:20px;left:20px;font-size:12px}
#raceMessage{top:40%;left:50%;transform:translateX(-50%);font-size:26px;font-weight:bold;text-align:center;text-shadow:0 0 20px #ed303b}
#racePositions{top:15px;right:15px;width:205px;font-size:12px}
#racePositions div{padding:4px 0;border-bottom:1px solid #ffffff12}
#tournamentPanel,#leaderPanel{background:#050a12ee;overflow:auto;padding:35px;pointer-events:auto}
#tournamentPanel .panel,#leaderPanel .panel{max-width:850px;margin:20px auto}
#tournamentList{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}
.tournamentCard{background:#1b2b40;padding:15px;border-radius:8px;border:1px solid #42546c}
#profile{position:absolute;top:15px;right:20px;background:#0b1421dd;padding:12px 16px;border:1px solid #40516a;border-radius:8px;font-size:13px;backdrop-filter:blur(10px)}
#garageHint{position:absolute;bottom:22px;right:25px;color:#d4dfeb;background:#0b1421bb;padding:10px 14px;border-radius:6px;font-size:12px}
#connection{color:#ffcf70;font-size:12px;margin-top:12px}
#ui .glowLine{height:2px;background:linear-gradient(90deg,transparent,#ed303b,transparent);margin:12px 0}
@media(max-width:650px){.logo{font-size:39px}#lobbyContent{padding:14px}#profile{top:auto;bottom:10px;right:10px}#racePositions{width:140px}}
</style>
</head>
<body>

<div id="three"></div>
<div id="ui">

<div id="login">
 <div class="panel" id="loginBox">
  <div class="logo">GRIDLINE <span>GP</span></div>
  <div class="kicker">ONLINE RACING CHAMPIONSHIP</div>
  <div class="glowLine"></div>
  <h2 id="authTitle">WELCOME BACK</h2>
  <input id="username" maxlength="16" autocomplete="username" placeholder="Gebruikersnaam">
  <input id="password" type="password" autocomplete="current-password" placeholder="Wachtwoord">
  <button id="authButton" style="width:100%;margin-top:10px">LOGIN</button>
  <button id="switchAuth" class="menuButton">Nog geen account? Registreren</button>
  <div id="authInfo" class="small"></div>
  <p class="small">Je hebt geen e-mailadres nodig.</p>
 </div>
</div>

<div id="lobby">
 <div id="lobbyContent">
  <div class="kicker">THE RACING WORLD IS YOURS</div>
  <div class="logo">GRIDLINE <span>GP</span></div>
  <h2>WELCOME TO THE GRID.</h2>
  <p class="subtitle">Stap in je wagen, kies een circuit en strijd tegen de beste coureurs.</p>
  <div class="glowLine"></div>
  <div id="garageCarName">FALCON GP</div>
  <div class="small">3D GARAGE · RACE WEEKEND · CHAMPIONSHIP</div>
  <button class="menuButton primary" id="singleBtn">▶ SINGLEPLAYER — RACE AGAINST BOTS</button>
  <button class="menuButton" id="multiBtn">MULTIPLAYER — CREATE / JOIN ROOM</button>
  <button class="menuButton" id="tournamentBtn">TOURNAMENTS</button>
  <button class="menuButton" id="leaderBtn">GLOBAL LEADERBOARD</button>
  <button class="menuButton" id="nextCar">CHANGE CAR</button>
  <select id="trackSelect">
   <option value="Spa-Francorchamps">Spa-Francorchamps — Belgium</option>
   <option value="Zolder">Zolder — Belgium</option>
   <option value="Silverstone">Silverstone — United Kingdom</option>
   <option value="Monza">Monza — Italy</option>
   <option value="Suzuka">Suzuka — Japan</option>
   <option value="Baku">Baku — Azerbaijan</option>
   <option value="COTA">Circuit of the Americas — USA</option>
   <option value="Sepang">Sepang — Malaysia</option>
   <option value="Las Vegas">Las Vegas — USA</option>
   <option value="Singapore">Singapore — Singapore</option>
  </select>
  <div id="connection">Connecting...</div>
 </div>
 <div id="profile">RACER: <span id="profileName">Racer</span><br>LEVEL: <span id="profileLevel">1</span> · <span id="profileCoins">500</span> SC</div>
 <div id="garageHint">3D GARAGE · DRAG TO ROTATE CAMERA</div>
</div>

<div id="raceHud">
 <button id="leaveRaceBtn" type="button">LEAVE RACE</button>
 <div id="raceTop">GRIDLINE GP<br><span id="raceLap">LAP 1 / 3</span><br><span id="raceWeather">DRY</span></div>
 <div id="raceSpeed">0 KM/H</div>
 <div id="raceHelp">W / ↑ GAS · S / ↓ BRAKE · A / D STEER · ESC PAUSE</div>
 <div id="raceMessage"></div>
 <div id="racePositions"></div>
</div>

<div id="tournamentPanel">
 <div class="panel">
  <h2>GRIDLINE TOURNAMENTS</h2>
  <p class="subtitle">Schrijf je in vóór de start. Verzamel punten tijdens de looptijd.</p>
  <div id="tournamentList">Toernooien laden...</div>
  <button id="closeTournaments">BACK TO LOBBY</button>
 </div>
</div>

<div id="leaderPanel">
 <div class="panel">
  <h2>GLOBAL LEADERBOARD</h2>
  <div id="leaderList">Leaderboard laden...</div>
  <button id="closeLeaderboard">BACK TO LOBBY</button>
 </div>
</div>

</div>

<script src="/socket.io/socket.io.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>
<script type="importmap">
{"imports":{"three":"https://unpkg.com/three@0.160.0/build/three.module.js"}}
</script>

<script type="module">
import * as THREE from "three";

const $=id=>document.getElementById(id);
let supabase=null,session=null,profile=null,registerMode=false;
let scene,camera,renderer,clock;
let garageCar=null,player=null,aiCars=[],remoteCars={};
let keys={},running=false,paused=false,currentMode="singleplayer";
let currentRoom="",carIndex=0,progress=0,lateral=0,speed=0,lap=1;
let trackPoints=[],raceStart=0,lastSend=0,rain=0,weather="DRY";
let garageRotation=0,dragging=false,lastMouseX=0;
let animationStarted=false;
let raceReturnTimer=null;
let socket=io();

const cars=[
 {name:"Falcon GP",color:0xe8323c,max:285,acc:95,turn:2.1},
 {name:"Vortex Racing",color:0x2389ef,max:305,acc:82,turn:1.8},
 {name:"Apex Motorsport",color:0xffc72d,max:275,acc:112,turn:1.9},
 {name:"Titan Racing",color:0x31c77b,max:275,acc:92,turn:2.5}
];

const tracks=[
 "Spa-Francorchamps","Zolder","Silverstone","Monza","Suzuka",
 "Baku","COTA","Sepang","Las Vegas","Singapore"
];

const driverNames=[
 "A. Verstappen","L. Hamilton","C. Leclerc","L. Norris","G. Russell",
 "O. Piastri","F. Alonso","C. Sainz","S. Perez","F. Leclerc",
 "P. Gasly","E. Ocon","Y. Tsunoda","L. Stroll","A. Albon",
 "N. Hulkenberg","K. Magnussen","D. Ricciardo","V. Bottas"
];

const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const rand=(a,b)=>a+Math.random()*(b-a);

async function init(){
 try{
  const response=await fetch("/config");
  const config=await response.json();

  if(config.supabaseUrl&&config.supabaseAnonKey&&window.supabase){
   supabase=window.supabase.createClient(config.supabaseUrl,config.supabaseAnonKey);
   const {data}=await supabase.auth.getSession();
   session=data.session;
  }
 }catch(error){
  console.error("SUPABASE INIT:",error);
 }

 setupSocket();

 if(session){
  await loadProfile();
  showLobby();
 }else{
  $("login").style.display="flex";
  setupAuth();
 }
}

function setupAuth(){
 $("switchAuth").onclick=()=>{
  registerMode=!registerMode;

  $("authTitle").textContent=registerMode?"CREATE ACCOUNT":"WELCOME BACK";
  $("authButton").textContent=registerMode?"REGISTER":"LOGIN";
  $("switchAuth").textContent=registerMode
   ?"Already have an account? Login"
   :"Nog geen account? Registreren";

  $("password").placeholder=registerMode
   ?"Wachtwoord (minimaal 8 tekens)"
   :"Wachtwoord";

  $("password").autocomplete=registerMode?"new-password":"current-password";
  $("authInfo").textContent="";
 };

 $("authButton").onclick=async()=>{
  if(!supabase){
   $("authInfo").textContent="Supabase is niet ingesteld. Controleer Render Environment Variables.";
   return;
  }

  const username=$("username").value.trim();
  const password=$("password").value;

  if(!/^[a-zA-Z0-9_-]{3,16}$/.test(username)){
   $("authInfo").textContent="Gebruikersnaam moet 3 tot 16 tekens bevatten. Gebruik letters, cijfers, _ of -.";
   return;
  }

  if(password.length<(registerMode?8:1)){
   $("authInfo").textContent=registerMode
    ?"Je wachtwoord moet minstens 8 tekens bevatten."
    :"Vul je wachtwoord in.";
   return;
  }

  $("authButton").disabled=true;
  $("authInfo").textContent=registerMode?"Account aanmaken...":"Inloggen...";

  try{
   const response=await fetch(registerMode?"/api/register":"/api/login",{
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({username,password})
   });

   const result=await response.json();

   if(!response.ok)throw new Error(result.error||"Er ging iets mis.");
   if(!result.session)throw new Error("Geen geldige sessie ontvangen.");

   const {data,error}=await supabase.auth.setSession({
    access_token:result.session.access_token,
    refresh_token:result.session.refresh_token
   });

   if(error)throw error;

   session=data.session;
   await loadProfile();

   $("login").style.display="none";
   showLobby();

  }catch(error){
   console.error("AUTH ERROR:",error);
   $("authInfo").textContent=error.message||"Inloggen is mislukt.";
  }finally{
   $("authButton").disabled=false;
  }
 };

 $("password").addEventListener("keydown",e=>{
  if(e.key==="Enter")$("authButton").click();
 });
}

async function api(path,options={}){
 if(!session)throw new Error("Log eerst in.");

 const response=await fetch(path,{
  ...options,
  headers:{
   "Content-Type":"application/json",
   "Authorization":"Bearer "+session.access_token,
   ...(options.headers||{})
  }
 });

 const data=await response.json();
 if(!response.ok)throw new Error(data.error||"Er ging iets mis.");
 return data;
}

async function loadProfile(){
 profile=await api("/api/profile");
}

function showLobby(){
 $("login").style.display="none";
 $("lobby").style.display="flex";
 $("profileName").textContent=profile?.username||"Racer";
 $("profileLevel").textContent=profile?.level||1;
 $("profileCoins").textContent=profile?.coins||500;
 $("connection").textContent="ACCOUNT CONNECTED";
 setupThree();
 showGarage();
}

function setupThree(){
 if(renderer){
  renderer.dispose();
  renderer.domElement.remove();
 }

 scene=new THREE.Scene();
 scene.background=new THREE.Color(0x101b2c);
 scene.fog=new THREE.Fog(0x101b2c,35,180);

 camera=new THREE.PerspectiveCamera(55,innerWidth/innerHeight,.1,600);
 renderer=new THREE.WebGLRenderer({antialias:true,alpha:false});
 renderer.setSize(innerWidth,innerHeight);
 renderer.setPixelRatio(Math.min(devicePixelRatio,1.5));
 renderer.shadowMap.enabled=true;
 renderer.shadowMap.type=THREE.PCFSoftShadowMap;
 renderer.toneMapping=THREE.ACESFilmicToneMapping;
 renderer.toneMappingExposure=1.15;
 $("three").appendChild(renderer.domElement);

 scene.add(new THREE.HemisphereLight(0xc9e3ff,0x263244,2));

 const keyLight=new THREE.DirectionalLight(0xffffff,3);
 keyLight.position.set(5,12,8);
 keyLight.castShadow=true;
 scene.add(keyLight);

 const blueLight=new THREE.PointLight(0x168cff,70,55);
 blueLight.position.set(-9,6,-5);
 scene.add(blueLight);

 const redLight=new THREE.PointLight(0xff263c,60,45);
 redLight.position.set(9,5,7);
 scene.add(redLight);

 const floor=new THREE.Mesh(
  new THREE.CylinderGeometry(22,22,.5,80),
  new THREE.MeshStandardMaterial({color:0x1b2736,metalness:.5,roughness:.5})
 );
 floor.position.y=-.3;
 floor.receiveShadow=true;
 scene.add(floor);

 for(const radius of [17,19,21]){
  const ring=new THREE.Mesh(
   new THREE.TorusGeometry(radius,.045,8,140),
   new THREE.MeshBasicMaterial({color:radius===19?0x258cff:0xe93442})
  );
  ring.rotation.x=Math.PI/2;
  ring.position.y=-.02;
  scene.add(ring);
 }

 for(let i=0;i<12;i++){
  const a=i/12*Math.PI*2;
  const pillar=new THREE.Mesh(
   new THREE.BoxGeometry(.8,8,.8),
   new THREE.MeshStandardMaterial({color:0x28394d,metalness:.5})
  );
  pillar.position.set(Math.cos(a)*19,4,Math.sin(a)*19);
  scene.add(pillar);

  const light=new THREE.PointLight(i%2?0x258cff:0xff3445,35,28);
  light.position.set(Math.cos(a)*15,7,Math.sin(a)*15);
  scene.add(light);
 }

 // Zwevende lichtdeeltjes in de garage.
 const particleGeometry=new THREE.BufferGeometry();
 const particlePositions=[];
 for(let i=0;i<180;i++){
  particlePositions.push(rand(-25,25),rand(0,14),rand(-25,25));
 }
 particleGeometry.setAttribute("position",new THREE.Float32BufferAttribute(particlePositions,3));
 const particles=new THREE.Points(
  particleGeometry,
  new THREE.PointsMaterial({color:0x7bc4ff,size:.12,transparent:true,opacity:.75})
 );
 particles.name="garageParticles";
 scene.add(particles);

 camera.position.set(13,8,17);
 camera.lookAt(0,1,0);
 clock=new THREE.Clock();
}

function makeCar(color){
