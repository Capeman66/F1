const express = require("express");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;

app.get("/", (req, res) => {
res.send(String.raw`<!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GRIDLINE GP</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#080e18;color:white;font-family:Arial;overflow:hidden}
#lobby{position:absolute;inset:0;background:linear-gradient(120deg,#080e18,#192d45);display:flex;align-items:center;justify-content:center}
.panel{width:90%;max-width:650px;background:#111d2c;padding:35px;border:1px solid #40516a;border-radius:14px}
h1{font-size:65px;font-style:italic;margin:0;color:white}
h1 span{color:#f33}
p{color:#aab8ca}
input,button{padding:13px;border:0;border-radius:6px;margin:5px}
input{background:#26364b;color:white;width:100%}
button{background:#ed303b;color:white;font-weight:bold;cursor:pointer}
button:hover{background:#ff525b}
#game{display:none}
#top{position:absolute;top:15px;left:15px;background:#101b2bdd;padding:15px;border-left:4px solid red}
#speed{position:absolute;right:25px;bottom:20px;font-size:45px;background:#101b2bdd;padding:15px}
#players{position:absolute;top:15px;right:15px;background:#101b2bdd;padding:15px}
#status{position:absolute;bottom:15px;left:15px;color:white}
canvas{display:block}
</style>
</head>
<body>

<div id="lobby">
 <div class="panel">
  <h1>GRIDLINE <span>GP</span></h1>
  <p>ONLINE MULTIPLAYER RACING</p>
  <input id="name" maxlength="16" placeholder="Jouw coureursnaam">
  <input id="room" maxlength="8" placeholder="Kamercode (leeg = nieuwe kamer)">
  <button onclick="connectRace()">CREATE / JOIN RACE</button>
  <p id="info">Maak een kamer of vul een kamercode in.</p>
 </div>
</div>

<div id="game">
 <div id="top">GRIDLINE GP<br><span id="roomLabel"></span></div>
 <div id="players">SPELERS: <span id="count">1</span></div>
 <div id="speed">0 KM/H</div>
 <div id="status">WASD / PIJLEN = RIJDEN</div>
</div>

<script src="/socket.io/socket.io.js"></script>
<script type="module">
import * as THREE from "https://unpkg.com/three@0.160.0/build/three.module.js";

const socket=io();
let scene,camera,renderer,car;
let otherCars={};
let keys={};
let speed=0,progress=0,steer=0;
let roomCode="";
let lastSend=0;

function connectRace(){
 const name=document.getElementById("name").value.trim()||"Racer";
 const room=document.getElementById("room").value.trim().toUpperCase();

 if(room){
  socket.emit("joinRoom",{roomCode:room,playerName:name});
 }else{
  socket.emit("createRoom",{playerName:name});
 }
 document.getElementById("info").textContent="Verbinden...";
}
window.connectRace=connectRace;

socket.on("roomCreated",code=>{
 roomCode=code;
 document.getElementById("room").value=code;
});

socket.on("roomJoined",data=>{
 roomCode=data.roomCode;
 document.getElementById("lobby").style.display="none";
 document.getElementById("game").style.display="block";
 document.getElementById("roomLabel").textContent="ROOM: "+roomCode;
 startGame();
 data.players.forEach(p=>{
  if(p.id!==socket.id)addOtherCar(p.id);
 });
 updateCount();
});

socket.on("roomError",message=>{
 document.getElementById("info").textContent=message;
});

socket.on("playerJoined",player=>{
 addOtherCar(player.id);
 updateCount();
});

socket.on("playerLeft",id=>{
 if(otherCars[id]){
  scene.remove(otherCars[id]);
  delete otherCars[id];
 }
 updateCount();
});

socket.on("playerUpdate",data=>{
 const c=otherCars[data.id];
 if(!c)return;
 c.position.set(data.position.x,data.position.y,data.position.z);
 c.rotation.y=data.rotation;
});

function updateCount(){
 document.getElementById("count").textContent=Object.keys(otherCars).length+1;
}

function makeCar(color){
 const group=new THREE.Group();
 const body=new THREE.Mesh(
  new THREE.BoxGeometry(2,0.65,4.5),
  new THREE.MeshStandardMaterial({color})
 );
 body.position.y=.6;
 group.add(body);

 const nose=new THREE.Mesh(
  new THREE.BoxGeometry(.8,.3,2),
  new THREE.MeshStandardMaterial({color})
 );
 nose.position.set(0,.55,-3);
 group.add(nose);

 const wing=new THREE.Mesh(
  new THREE.BoxGeometry(3,.2,.5),
  new THREE.MeshStandardMaterial({color:0x151515})
 );
 wing.position.set(0,.7,2.4);
 group.add(wing);

 for(const x of [-1.15,1.15]){
  for(const z of [-1.5,1.5]){
   const wheel=new THREE.Mesh(
    new THREE.CylinderGeometry(.45,.45,.35,16),
    new THREE.MeshStandardMaterial({color:0x080808})
   );
   wheel.rotation.z=Math.PI/2;
   wheel.position.set(x,.4,z);
   group.add(wheel);
  }
 }
 return group;
}

function addOtherCar(id){
 if(otherCars[id])return;
 const c=makeCar(0x288bff);
 scene.add(c);
 otherCars[id]=c;
}

function startGame(){
 scene=new THREE.Scene();
 scene.background=new THREE.Color(0x91b6d2);
 scene.fog=new THREE.Fog(0x91b6d2,100,350);

 camera=new THREE.PerspectiveCamera(80,innerWidth/innerHeight,.1,1000);
 renderer=new THREE.WebGLRenderer({antialias:true});
 renderer.setSize(innerWidth,innerHeight);
 renderer.setPixelRatio(Math.min(devicePixelRatio,1.5));
 document.body.appendChild(renderer.domElement);

 scene.add(new THREE.HemisphereLight(0xffffff,0x405040,2));
 const sun=new THREE.DirectionalLight(0xffffff,2);
 sun.position.set(40,100,30);
 scene.add(sun);

 const ground=new THREE.Mesh(
  new THREE.PlaneGeometry(600,600),
  new THREE.MeshStandardMaterial({color:0x28603a})
 );
 ground.rotation.x=-Math.PI/2;
 ground.position.y=-.2;
 scene.add(ground);

 const road=new THREE.Mesh(
  new THREE.RingGeometry(48,64,100),
  new THREE.MeshStandardMaterial({color:0x30343a,side:THREE.DoubleSide})
 );
 road.rotation.x=-Math.PI/2;
 road.position.y=.02;
 scene.add(road);

 // Start op het circuit.
 car=makeCar(0xff303b);
 scene.add(car);
 car.position.set(0,.1,56);

 camera.position.set(0,2,51);
 camera.lookAt(0,2,90);

 animate();
}

function animate(){
 requestAnimationFrame(animate);
 if(!scene)return;

 const dt=Math.min(.04,clockDelta());

 if(keys.KeyW||keys.ArrowUp)speed+=55*dt;
 else speed-=20*dt;

 if(keys.KeyS||keys.ArrowDown)speed-=90*dt;
 speed=Math.max(0,Math.min(260,speed));

 const turn=(keys.KeyA||keys.ArrowLeft?-1:0)+
            (keys.KeyD||keys.ArrowRight?1:0);

 steer+=((turn-steer)*Math.min(1,dt*5));

 progress+=speed*dt*.04;
 car.rotation.y=steer*.35;
 car.position.x+=steer*speed*dt*.018;
 car.position.z-=speed*dt*.035;

 // Beperk de auto tot de baan.
 car.position.x=Math.max(-8,Math.min(8,car.position.x));

 camera.position.set(
  car.position.x,
  car.position.y+2,
  car.position.z+5
 );
 camera.lookAt(
  car.position.x,
  car.position.y+1,
  car.position.z-25
 );

 document.getElementById("speed").textContent=Math.round(speed)+" KM/H";

 const now=performance.now();
 if(now-lastSend>50){
  socket.emit("playerUpdate",{
   position:{
    x:car.position.x,
    y:car.position.y,
    z:car.position.z
   },
   rotation:car.rotation.y,
   speed:speed
  });
  lastSend=now;
 }

 renderer.render(scene,camera);
}

let previous=performance.now();
function clockDelta(){
 const now=performance.now();
 const dt=(now-previous)/1000;
 previous=now;
 return dt;
}

addEventListener("keydown",e=>keys[e.code]=true);
addEventListener("keyup",e=>keys[e.code]=false);

addEventListener("resize",()=>{
 if(!camera||!renderer)return;
 camera.aspect=innerWidth/innerHeight;
 camera.updateProjectionMatrix();
 renderer.setSize(innerWidth,innerHeight);
});
</script>
</body>
</html>`);
});

const rooms=new Map();

io.on("connection",socket=>{
 socket.on("createRoom",({playerName})=>{
  const code=Math.random().toString(36).substring(2,8).toUpperCase();
  rooms.set(code,new Set());
  join(socket,code,playerName);
  socket.emit("roomCreated",code);
 });

 socket.on("joinRoom",({roomCode,playerName})=>{
  const code=String(roomCode||"").toUpperCase();
  if(!rooms.has(code)){
   socket.emit("roomError","Deze kamer bestaat niet.");
   return;
  }
  if(rooms.get(code).size>=20){
   socket.emit("roomError","Deze race zit vol.");
   return;
  }
  join(socket,code,playerName);
 });

 socket.on("playerUpdate",data=>{
  const code=socket.data.roomCode;
  if(!code||!rooms.has(code))return;

  // Controleer de ontvangen positie voordat deze wordt doorgestuurd.
  if(!data||!data.position)return;
  const p=data.position;
  if(![p.x,p.y,p.z,data.rotation,data.speed].every(Number.isFinite))return;

  socket.to(code).emit("playerUpdate",{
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

function join(socket,code,name){
 const room=rooms.get(code);
 if(!room)return;

 socket.join(code);
 socket.data.roomCode=code;
 room.add(socket.id);

 socket.emit("roomJoined",{
  roomCode:code,
  playerId:socket.id,
  players:[...room].map(id=>({
   id,
   name:id===socket.id?String(name||"Racer").slice(0,16):"Racer"
  }))
 });

 socket.to(code).emit("playerJoined",{
  id:socket.id,
  name:String(name||"Racer").slice(0,16)
 });
}

server.listen(PORT,"0.0.0.0",()=>{
 console.log("GRIDLINE GP running on port "+PORT);
});
