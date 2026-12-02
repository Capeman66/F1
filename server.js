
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
 const group=new THREE.Group();
 const paint=new THREE.MeshStandardMaterial({color,metalness:.55,roughness:.25});
 const dark=new THREE.MeshStandardMaterial({color:0x11151c,metalness:.3});
 const rubber=new THREE.MeshStandardMaterial({color:0x08090b});
 const carbon=new THREE.MeshStandardMaterial({color:0x20252d,metalness:.4});

 function box(w,h,d,x,y,z,mat){
  const m=new THREE.Mesh(new THREE.BoxGeometry(w,h,d),mat);
  m.position.set(x,y,z);
  m.castShadow=true;
  group.add(m);
  return m;
 }

 box(1.7,.45,4.2,0,.55,0,paint);
 box(.7,.25,2.1,0,.48,-2.8,paint);
 box(2.9,.18,.45,0,.62,2.5,carbon);
 box(2.7,.18,.4,0,1,-2.2,paint);
 box(.75,.45,1.2,0,.92,-.45,dark);
 box(.15,.55,1.2,0,1.2,-.45,dark);
 box(1.2,.12,.5,0,.8,1.5,carbon);

 for(const x of [-1.05,1.05]){
  for(const z of [-1.45,1.65]){
   const w=new THREE.Mesh(new THREE.CylinderGeometry(.42,.42,.3,24),rubber);
   w.rotation.z=Math.PI/2;
   w.position.set(x,.4,z);
   w.castShadow=true;
   group.add(w);

   const hub=new THREE.Mesh(new THREE.CylinderGeometry(.15,.15,.32,16),dark);
   hub.rotation.z=Math.PI/2;
   hub.position.copy(w.position);
   group.add(hub);
  }
 }

 const halo=new THREE.Mesh(
  new THREE.TorusGeometry(.55,.055,8,32,Math.PI),
  new THREE.MeshStandardMaterial({color:0xb8c3d0,metalness:.8})
 );
 halo.rotation.z=Math.PI;
 halo.position.set(0,1.45,-.4);
 group.add(halo);

 const glow=new THREE.PointLight(color,3,7);
 glow.position.set(0,.5,2);
 group.add(glow);

 return group;
}

function showGarage(){
 if(garageCar)scene.remove(garageCar);
 garageCar=makeCar(cars[carIndex].color);
 scene.add(garageCar);
 $("garageCarName").textContent=cars[carIndex].name.toUpperCase();
}

$("nextCar").onclick=()=>{
 carIndex=(carIndex+1)%cars.length;
 showGarage();
};

function rendererLoop(){
 requestAnimationFrame(rendererLoop);
 if(!renderer||!scene)return;

 const dt=Math.min(clock?.getDelta()||.016,.05);

 if($("lobby").style.display!=="none"&&garageCar){
  garageCar.rotation.y+=dt*.32;
  camera.position.x=17*Math.sin(garageRotation);
  camera.position.z=17*Math.cos(garageRotation);
  camera.lookAt(0,1,0);
  garageRotation+=dt*.035;

  const particles=scene.getObjectByName("garageParticles");
  if(particles)particles.rotation.y+=dt*.025;
 }

 if(running&&!paused)updateRace(dt);
 renderer.render(scene,camera);
}

function createTrack(){
 const points=[],count=600;
 const index=tracks.indexOf($("trackSelect").value);
 const shapes=[
  [110,72,8,12],[82,56,4,6],[105,70,6,9],[115,58,3,7],
  [90,75,12,14],[102,62,7,10],[104,72,10,5],[96,74,8,13],
  [110,66,5,8],[94,68,9,14]
 ];
 const s=shapes[Math.max(0,index)];

 for(let i=0;i<count;i++){
  const t=i/count*Math.PI*2;
  const x=Math.cos(t)*s[0]+Math.sin(t*3+s[2])*13;
  const z=Math.sin(t)*s[1]+Math.cos(t*4+s[3])*8;
  points.push(new THREE.Vector3(x,0,z));
 }
 return points;
}

function tangentAt(i){
 return trackPoints[(i+1)%600].clone()
  .sub(trackPoints[(i+599)%600]).normalize();
}

function sideAt(i){
 const t=tangentAt(i);
 return new THREE.Vector3(-t.z,0,t.x).normalize();
}

function trackPoint(p){
 return trackPoints[((Math.floor(p)%600)+600)%600];
}

function buildCircuit(){
 trackPoints=createTrack();
 const verts=[],indices=[];

 for(let i=0;i<=600;i++){
  const p=trackPoints[i%600],s=sideAt(i%600);
  const l=p.clone().addScaledVector(s,-7);
  const r=p.clone().addScaledVector(s,7);
  verts.push(l.x,.03,l.z,r.x,.03,r.z);
 }

 for(let i=0;i<600;i++){
  const a=i*2,b=a+1,c=a+2,d=a+3;
  indices.push(a,b,c,b,d,c);
 }

 const geo=new THREE.BufferGeometry();
 geo.setAttribute("position",new THREE.Float32BufferAttribute(verts,3));
 geo.setIndex(indices);
 geo.computeVertexNormals();

 const road=new THREE.Mesh(
  geo,
  new THREE.MeshStandardMaterial({
   color:0x30343a,roughness:.9,side:THREE.DoubleSide
  })
 );
 road.receiveShadow=true;
 scene.add(road);

 const ground=new THREE.Mesh(
  new THREE.PlaneGeometry(900,900),
  new THREE.MeshStandardMaterial({color:0x285235})
 );
 ground.rotation.x=-Math.PI/2;
 ground.position.y=-.12;
 ground.receiveShadow=true;
 scene.add(ground);

 for(let i=0;i<600;i+=6){
  const p=trackPoints[i],s=sideAt(i);
  for(const sign of [-1,1]){
   const curb=new THREE.Mesh(
    new THREE.BoxGeometry(2.4,.15,1.3),
    new THREE.MeshStandardMaterial({
     color:i%12===0?0xe63c42:0xf3f3f3
    })
   );
   curb.position.copy(p).addScaledVector(s,sign*7.7);
   curb.position.y=.12;
   curb.rotation.y=Math.atan2(tangentAt(i).x,tangentAt(i).z);
   scene.add(curb);
  }
 }

 // Fans, tribunes en lichtmasten.
 for(let i=0;i<600;i+=60){
  const p=trackPoints[i],s=sideAt(i);

  for(const sign of [-1,1]){
   const stand=new THREE.Mesh(
    new THREE.BoxGeometry(22,5,5),
    new THREE.MeshStandardMaterial({color:0x34445b,metalness:.3})
   );
   stand.position.copy(p).addScaledVector(s,sign*22);
   stand.position.y=2.3;
   stand.rotation.y=Math.atan2(tangentAt(i).x,tangentAt(i).z);
   scene.add(stand);

   for(let j=0;j<90;j++){
    const fan=new THREE.Mesh(
     new THREE.BoxGeometry(.32,.55,.3),
     new THREE.MeshStandardMaterial({
      color:[0xe74c52,0xeeeeee,0x2685d9,0xf3c64e,0x42b883][j%5]
     })
    );
    fan.position.set(
     stand.position.x+rand(-9,9),
     rand(3.2,5.2),
     stand.position.z+rand(-1.7,1.7)
    );
    scene.add(fan);
   }

   const floodlight=new THREE.PointLight(0xffffff,22,45);
   floodlight.position.copy(p).addScaledVector(s,sign*22);
   floodlight.position.y=9;
   scene.add(floodlight);
  }
 }

 const pit=new THREE.Mesh(
  new THREE.BoxGeometry(30,7,12),
  new THREE.MeshStandardMaterial({color:0x253447,metalness:.35})
 );
 pit.position.copy(trackPoints[0]).add(new THREE.Vector3(22,3.5,-15));
 scene.add(pit);

 for(let i=0;i<130;i++){
  const p=trackPoints[Math.floor(rand(0,600))];
  const s=sideAt(Math.floor(rand(0,600)));
  const sign=Math.random()<.5?-1:1;
  const tree=new THREE.Group();

  const trunk=new THREE.Mesh(
   new THREE.CylinderGeometry(.3,.5,2,7),
   new THREE.MeshStandardMaterial({color:0x60432a})
  );
  trunk.position.y=1;
  tree.add(trunk);

  const crown=new THREE.Mesh(
   new THREE.ConeGeometry(2.4,6,8),
   new THREE.MeshStandardMaterial({color:0x17502c})
  );
  crown.position.y=4;
  tree.add(crown);

  tree.position.copy(p).addScaledVector(s,sign*rand(28,75));
  scene.add(tree);
 }

 // Start/finish-markering.
 const startLine=new THREE.Mesh(
  new THREE.BoxGeometry(14,.08,1.5),
  new THREE.MeshBasicMaterial({color:0xffffff})
 );
 startLine.position.copy(trackPoints[0]);
 startLine.position.y=.15;
 scene.add(startLine);
}

function clearCircuit(){
 for(const child of [...scene.children]){
  if(!child.isLight)scene.remove(child);
 }
}

function startRace(mode){
 currentMode=mode;
 $("lobby").style.display="none";
 $("tournamentPanel").style.display="none";
 $("leaderPanel").style.display="none";
 $("raceHud").style.display="block";

 $("raceMessage").textContent="GET READY";
 running=false;
 paused=false;
 speed=0;
 progress=0;
 lateral=0;
 lap=1;

 clearCircuit();
 trackPoints=createTrack();
 buildCircuit();

 player=makeCar(cars[carIndex].color);
 scene.add(player);
 player.position.copy(trackPoints[0]);
 player.position.y=.15;

 aiCars=[];

 const botCount=mode==="multiplayer"
  ?Math.max(0,19-Object.keys(remoteCars).length)
  :19;

 for(let i=0;i<botCount;i++){
  const ai=makeCar([0x2587df,0xe3e3e3,0xc93242,0x1aa56c,0xe2ad27][i%5]);
  scene.add(ai);
  aiCars.push({
   mesh:ai,
   progress:-15-i*7,
   speed:rand(210,260),
   skill:rand(.9,1.08),
   name:driverNames[i]
  });
 }

 for(const id of Object.keys(remoteCars)){
  scene.add(remoteCars[id]);
 }

 const start=trackPoints[0];
 camera.position.set(start.x,2,start.z+5);
 camera.lookAt(start.x,1,start.z-30);

 setWeather();
 raceStart=performance.now();
 running=true;

 setTimeout(()=>{
  if(running)$("raceMessage").textContent="";
 },1600);
}

function setWeather(){
 const r=Math.random();
 if(r<.5){weather="DRY";rain=0}
 else if(r<.73){weather="LIGHT RAIN";rain=.3}
 else if(r<.9){weather="HEAVY RAIN";rain=.7}
 else{weather="CHANGEABLE";rain=.15}
 $("raceWeather").textContent=weather;
}

function updateRace(dt){
 const stat=cars[carIndex];
 const gas=keys.KeyW||keys.ArrowUp;
 const brake=keys.KeyS||keys.ArrowDown;
 const left=keys.KeyA||keys.ArrowLeft;
 const right=keys.KeyD||keys.ArrowRight;

 if(gas)speed+=stat.acc*dt;
 else speed-=20*dt;
 if(brake)speed-=stat.acc*1.6*dt;

 speed=clamp(speed,0,stat.max*(1-rain*.22));

 const turn=(right?1:0)-(left?1:0);
 lateral+=turn*stat.turn*dt*(.5+speed/150);
 lateral=clamp(lateral,-5.7,5.7);

 progress+=speed*dt*.055;

 if(progress>=600){
  progress-=600;
  lap++;
  if(lap>3){
   finishRace();
   return;
  }
 }

 const i=Math.floor(progress)%600;
 const center=trackPoint(progress);
 const tangent=tangentAt(i);
 const side=sideAt(i);

 player.position.copy(center).addScaledVector(side,lateral);
 player.position.y=.15;
 player.rotation.y=Math.atan2(tangent.x,tangent.z)+Math.PI;

 camera.position.copy(player.position)
  .add(new THREE.Vector3(0,2,0))
  .addScaledVector(tangent,-4);

 camera.lookAt(player.position.clone()
  .addScaledVector(tangent,28)
  .add(new THREE.Vector3(0,1,0)));

 for(const ai of aiCars){
  ai.progress+=dt*ai.speed*ai.skill*(1-rain*.15)*.055;
  const p=trackPoint(ai.progress);
  const idx=Math.floor(ai.progress)%600;
  const t=tangentAt(idx);
  const s=sideAt(idx);
  const lane=(aiCars.indexOf(ai)%3-1)*2.8;

  ai.mesh.position.copy(p).addScaledVector(s,lane);
  ai.mesh.position.y=.15;
  ai.mesh.rotation.y=Math.atan2(t.x,t.z)+Math.PI;
 }

 $("raceSpeed").textContent=Math.round(speed)+" KM/H";
 $("raceLap").textContent="LAP "+lap+" / 3";

 const now=performance.now();
 if(currentMode==="multiplayer"&&now-lastSend>50){
  socket.emit("playerUpdate",{
   position:{x:player.position.x,y:player.position.y,z:player.position.z},
   rotation:player.rotation.y,
   speed
  });
  lastSend=now;
 }

 updateRacePositions();
}

function updateRacePositions(){
 const list=[{name:"YOU",progress:(lap-1)*600+progress}];

 for(const ai of aiCars){
  list.push({name:ai.name,progress:ai.progress});
 }

 list.sort((a,b)=>b.progress-a.progress);

 $("racePositions").innerHTML="<b>RACE POSITIONS</b><br>"+
  list.slice(0,8).map((p,i)=>"<div>"+(i+1)+". "+p.name+"</div>").join("");
}

async function finishRace(){
 running=false;
 const elapsed=(performance.now()-raceStart)/1000;

 const standings=[{name:"YOU",progress:1800+progress}];
 aiCars.forEach(ai=>standings.push({name:ai.name,progress:ai.progress}));
 standings.sort((a,b)=>b.progress-a.progress);

 const position=standings.findIndex(x=>x.name==="YOU")+1;
 $("raceMessage").textContent="RACE FINISHED — P"+position;

 if(session){
  try{
   const result=await api("/api/results",{
    method:"POST",
    body:JSON.stringify({
     track:$("trackSelect").value,
     position,
     time_seconds:elapsed,
     mode:currentMode
    })
   });

   profile.coins=result.coins;
   profile.xp=result.xp;
   profile.level=result.level;
   $("profileCoins").textContent=profile.coins;
   $("profileLevel").textContent=profile.level;
  }catch(error){
   console.error("SAVE RACE:",error);
   $("raceMessage").textContent+=" — RESULT SAVE FAILED";
  }
 }

 setTimeout(()=>{
  $("raceHud").style.display="none";
  $("lobby").style.display="flex";
  setupThree();
  showGarage();
 },3500);
}

/* ---------------- MULTIPLAYER ---------------- */

function setupSocket(){
 socket.on("connect",()=>{
  $("connection").textContent="ONLINE · "+socket.id.slice(0,6);
 });

 socket.on("disconnect",()=>{
  $("connection").textContent="CONNECTION LOST";
 });

 socket.on("roomCreated",code=>{
  currentRoom=code;
  $("connection").textContent="ROOM CODE: "+code;
 });

 socket.on("roomJoined",data=>{
  currentRoom=data.roomCode;
  $("connection").textContent="JOINED ROOM: "+data.roomCode;

  data.players.forEach(p=>{
   if(p.id!==socket.id)addRemoteCar(p.id);
  });

  startRace("multiplayer");
 });

 socket.on("roomError",msg=>alert(msg));
 socket.on("playerJoined",p=>addRemoteCar(p.id));

 socket.on("playerLeft",id=>{
  if(remoteCars[id]){
   if(scene)scene.remove(remoteCars[id]);
   delete remoteCars[id];
  }
 });

 socket.on("playerUpdate",data=>{
  const c=remoteCars[data.id];
  if(!c||!data.position)return;

  c.position.set(data.position.x,data.position.y,data.position.z);
  c.rotation.y=data.rotation;
 });
}

function addRemoteCar(id){
 if(remoteCars[id])return;
 remoteCars[id]=makeCar(0x2493ff);
 if(scene)scene.add(remoteCars[id]);
}

$("singleBtn").onclick=()=>startRace("singleplayer");

$("multiBtn").onclick=()=>{
 const room=prompt("Vul een kamercode in of laat leeg om een nieuwe kamer te maken:");
 const playerName=profile?.username||"Racer";

 if(room&&room.trim()){
  socket.emit("joinRoom",{
   roomCode:room.trim().toUpperCase(),
   playerName
  });
 }else{
  socket.emit("createRoom",{playerName});
 }
};

/* ---------------- TOURNAMENTS ---------------- */

$("tournamentBtn").onclick=async()=>{
 $("lobby").style.display="none";
 $("tournamentPanel").style.display="block";

 try{
  const tournaments=await fetch("/api/tournaments").then(r=>r.json());
  $("tournamentList").innerHTML="";

  if(!tournaments.length){
   $("tournamentList").textContent="Er zijn nog geen toernooien aangemaakt.";
  }

  tournaments.forEach(t=>{
   const card=document.createElement("div");
   card.className="tournamentCard";
   card.innerHTML="<h3></h3><p></p><p></p><p></p><button>JOIN TOURNAMENT</button>";

   card.querySelector("h3").textContent=t.name;
   card.querySelectorAll("p")[0].textContent="Circuit: "+t.track;
   card.querySelectorAll("p")[1].textContent="Start: "+new Date(t.starts_at).toLocaleString();
   card.querySelectorAll("p")[2].textContent="Einde: "+new Date(t.ends_at).toLocaleString();

   card.querySelector("button").onclick=async()=>{
    try{
     await api("/api/tournaments/"+t.id+"/join",{
      method:"POST",
      body:"{}"
     });
     alert("Je bent ingeschreven!");
    }catch(error){
     alert(error.message);
    }
   };

   $("tournamentList").appendChild(card);
  });
 }catch(error){
  $("tournamentList").textContent="Kon toernooien niet laden: "+error.message;
 }
};

$("leaderBtn").onclick=async()=>{
 $("lobby").style.display="none";
 $("leaderPanel").style.display="block";

 try{
  const response=await fetch("/api/leaderboard");
  const rows=await response.json();

  if(!response.ok)throw new Error(rows.error||"Leaderboard laden mislukt.");

  $("leaderList").innerHTML="";

  if(!rows.length){
   $("leaderList").textContent="Er staan nog geen spelers op het leaderboard.";
  }

  rows.forEach((p,i)=>{
   const row=document.createElement("p");
   row.textContent=(i+1)+". "+p.username+" — LEVEL "+p.level+" — "+p.coins+" SC";
   $("leaderList").appendChild(row);
  });
 }catch(error){
  $("leaderList").textContent="Leaderboard niet beschikbaar: "+error.message;
 }
};

$("closeTournaments").onclick=()=>{
 $("tournamentPanel").style.display="none";
 $("lobby").style.display="flex";
};

$("closeLeaderboard").onclick=()=>{
 $("leaderPanel").style.display="none";
 $("lobby").style.display="flex";
};

/* ---------------- CONTROLS ---------------- */

addEventListener("keydown",e=>{
 keys[e.code]=true;

 if(e.code==="Escape"&&running){
  paused=!paused;
  $("raceMessage").textContent=paused?"PAUSED":"";
 }
});

addEventListener("keyup",e=>keys[e.code]=false);

addEventListener("resize",()=>{
 if(!camera||!renderer)return;
 camera.aspect=innerWidth/innerHeight;
 camera.updateProjectionMatrix();
 renderer.setSize(innerWidth,innerHeight);
});

rendererLoop();
init();
</script>
</body>
</html>`);
});

/* ---------------- MULTIPLAYER SERVER ---------------- */

const rooms = new Map();

io.on("connection", socket => {
 socket.on("createRoom", data => {
  const code = Math.random().toString(36).slice(2, 8).toUpperCase();

  rooms.set(code, new Set());
  joinRoom(socket, code, data?.playerName);
  socket.emit("roomCreated", code);
 });

 socket.on("joinRoom", data => {
  const code = String(data?.roomCode || "").trim().toUpperCase();

  if (!rooms.has(code)) {
   socket.emit("roomError", "Deze kamer bestaat niet.");
   return;
  }

  if (rooms.get(code).size >= 20) {
   socket.emit("roomError", "Deze kamer is vol.");
   return;
  }

  joinRoom(socket, code, data?.playerName);
 });

 socket.on("playerUpdate", data => {
  const code = socket.data.roomCode;
  if (!code || !rooms.has(code) || !data?.position) return;

  const p = data.position;
  if (![p.x,p.y,p.z,data.rotation,data.speed].every(Number.isFinite)) return;

  socket.to(code).emit("playerUpdate", {
   id:socket.id,
   position:{x:p.x,y:p.y,z:p.z},
   rotation:data.rotation,
   speed:data.speed
  });
 });

 socket.on("disconnect",()=>{
  const code=socket.data.roomCode;
  if(!code||!rooms.has(code))return;

  rooms.get(code).delete(socket.id);
  socket.to(code).emit("playerLeft",socket.id);

  if(rooms.get(code).size===0)rooms.delete(code);
 });
});

function joinRoom(socket,code,name){
 const room=rooms.get(code);
 if(!room)return;

 socket.join(code);
 socket.data.roomCode=code;
 room.add(socket.id);

 socket.emit("roomJoined",{
  roomCode:code,
  players:[...room].map(id=>({
   id,
   name:id===socket.id?name:"Racer"
  }))
 });

 socket.to(code).emit("playerJoined",{
  id:socket.id,
  name:name||"Racer"
 });
}

server.listen(PORT,"0.0.0.0",()=>{
 console.log("GRIDLINE GP running on port "+PORT);
});
