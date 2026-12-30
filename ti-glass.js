
(function(){
"use strict";
/* ---- RESULT LOCATION MAP (OpenStreetMap) ----
   Kisi bhi tool ke result me location mile (coords, city/country/address,
   ya IP) to woh yahan real map par pin hoti hai. Decorative pins nahi. */
var tiMap=null, tiLayer=null, tiPins={}, tiGeoQueue=Promise.resolve(), tiMapReady=null;
function tiEsc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function tiInitMap(){
  if(tiMapReady)return tiMapReady;
  tiMapReady=new Promise(function(resolve){
    var wrap=document.getElementById('globe-wrap');
    if(!wrap){resolve(null);return}
    var panel=document.createElement('section');panel.id='ti-map-panel';
    panel.innerHTML='<div class="ti-map-head"><b>📍 RESULT LOCATION MAP</b><span id="ti-map-status">Koi tool chalao — result me location mili to yahan pin hogi</span><button id="ti-map-clear" type="button">Pins saaf karo</button></div><div id="ti-osm"></div>';
    wrap.parentNode.insertBefore(panel,wrap.nextSibling);
    var css=document.createElement('link');css.rel='stylesheet';
    css.href='https://unpkg.com/leaflet@1.9.4/dist/leaflet.css';document.head.appendChild(css);
    var js=document.createElement('script');js.src='https://unpkg.com/leaflet@1.9.4/dist/leaflet.js';
    js.onload=function(){
      tiMap=L.map('ti-osm',{worldCopyJump:true,scrollWheelZoom:false,dragging:window.innerWidth>900}).setView([22.57,88.36],3);
      L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png',{
        maxZoom:19,attribution:'&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
      }).addTo(tiMap);
      tiLayer=L.layerGroup().addTo(tiMap);
      document.getElementById('ti-map-clear').addEventListener('click',tiClearPins);
      setTimeout(function(){tiMap.invalidateSize()},300);
      resolve(tiMap);
    };
    js.onerror=function(){document.getElementById('ti-map-status').textContent='Map load nahi hua — internet check karo';resolve(null)};
    document.head.appendChild(js);
  });
  return tiMapReady;
}
function tiClearPins(){
  tiPins={};
  if(tiLayer)tiLayer.clearLayers();
  var st=document.getElementById('ti-map-status');
  if(st)st.textContent='Pins saaf. Koi tool chalao — result me location mili to yahan pin hogi';
}
function tiAddPin(lat,lon,label,tool,query,approx){
  lat=parseFloat(lat);lon=parseFloat(lon);
  if(!isFinite(lat)||!isFinite(lon)||Math.abs(lat)>90||Math.abs(lon)>180||(!lat&&!lon))return;
  tiInitMap().then(function(map){
    if(!map)return;
    var key=lat.toFixed(3)+','+lon.toFixed(3)+'|'+label;
    if(tiPins[key])return;
    var icon=L.divIcon({className:'ti-divicon',html:'<div class="ti-real-pin"><i></i></div>',iconSize:[30,42],iconAnchor:[15,42],popupAnchor:[0,-40]});
    var marker=L.marker([lat,lon],{icon:icon}).addTo(tiLayer);
    marker.bindPopup('<b>📍 '+tiEsc(label)+'</b><br>Tool: '+tiEsc(tool||'-')+'<br>Search: '+tiEsc(query||'-')+
      '<br>Coords: '+lat.toFixed(5)+', '+lon.toFixed(5)+(approx?'<br><i>Approximate location (city/country level)</i>':'')+
      '<br><a target="_blank" rel="noopener" href="https://www.openstreetmap.org/?mlat='+lat+'&mlon='+lon+'#map=12/'+lat+'/'+lon+'">OpenStreetMap me kholo</a>');
    tiPins[key]=marker;
    var keys=Object.keys(tiPins);
    document.getElementById('ti-map-status').textContent=keys.length+' location pin'+(keys.length>1?'s':'')+' — latest: '+label;
    var bounds=Object.values(tiPins).map(function(m){return m.getLatLng()});
    if(bounds.length===1)map.flyTo(bounds[0],Math.max(map.getZoom(),6),{duration:1.2});
    else map.flyToBounds(L.latLngBounds(bounds).pad(0.25),{duration:1.2});
    marker.openPopup();
    document.getElementById('ti-map-panel').scrollIntoView({behavior:'smooth',block:'nearest'});
  });
}
function tiGeocode(place,label,tool,query){
  if(!place||place.length<3)return;
  tiGeoQueue=tiGeoQueue.then(function(){
    return fetch('/api/geocode?q='+encodeURIComponent(place)).then(function(r){return r.ok?r.json():null})
      .then(function(d){if(d&&d.lat!=null)tiAddPin(d.lat,d.lon,label||place,tool,query,true)})
      .catch(function(){});
  });
}
function tiLocateIp(ip,tool,query){
  fetch('/api/locate-ip?ip='+encodeURIComponent(ip)).then(function(r){return r.ok?r.json():null})
    .then(function(d){if(d&&d.lat!=null)tiAddPin(d.lat,d.lon,[d.city,d.region,d.country].filter(Boolean).join(', ')+' · '+ip,tool,query,true)})
    .catch(function(){});
}
var TI_IP_RE=/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;
function tiScanResult(data,tool,query){
  if(!data||typeof data!=='object')return;
  var foundCoord=false, places=[], ips=[];
  (function walk(o,depth){
    if(!o||typeof o!=='object'||depth>7)return;
    var lat=o.lat!=null?o.lat:(o.latitude!=null?o.latitude:o.latitud);
    var lon=o.lon!=null?o.lon:(o.lng!=null?o.lng:o.longitude);
    if(lat!=null&&lon!=null&&isFinite(parseFloat(lat))&&isFinite(parseFloat(lon))){
      foundCoord=true;
      tiAddPin(lat,lon,[o.city,o.region||o.regionName||o.state,o.country].filter(Boolean).join(', ')||o.display_name||o.label||query||'Location',tool,query,false);
    }
    if(typeof o.loc==='string'&&/^-?\d+\.?\d*,-?\d+\.?\d*$/.test(o.loc.trim())){
      var p=o.loc.split(',');foundCoord=true;tiAddPin(p[0],p[1],[o.city,o.country].filter(Boolean).join(', ')||query,tool,query,true);
    }
    if(Array.isArray(o.coordinates)&&o.coordinates.length===2&&isFinite(parseFloat(o.coordinates[0]))){
      /* GeoJSON order [lon,lat] */
      foundCoord=true;tiAddPin(o.coordinates[1],o.coordinates[0],o.name||query||'Location',tool,query,false);
    }
    var city=o.city, country=o.country||o.country_name, region=o.region||o.regionName||o.state||o.province;
    if(typeof city==='string'&&city)places.push([city,region,country].filter(Boolean).join(', '));
    ['location','address','currentLocation','place','headquarters','hq'].forEach(function(k){
      if(typeof o[k]==='string'&&o[k].length>2&&o[k].length<120&&!/https?:|@/.test(o[k]))places.push(o[k]);
    });
    if(typeof o.region==='string'&&o.region&&o.region!=='unknown'&&/phone/i.test(tool||''))
      places.push(o.region);
    ['ip','query','ip_address','host_ip'].forEach(function(k){
      if(typeof o[k]==='string'&&TI_IP_RE.test(o[k]))ips.push(o[k].match(TI_IP_RE)[0]);
    });
    Object.keys(o).forEach(function(k){if(k.indexOf('__')!==0)walk(o[k],depth+1)});
  })(data,0);
  if(foundCoord)return;
  var uniqPlaces=[...new Set(places)].slice(0,3);
  if(uniqPlaces.length){uniqPlaces.forEach(function(p){tiGeocode(p,p,tool,query)});return}
  var ip=(query&&TI_IP_RE.test(query))?query.match(TI_IP_RE)[0]:(ips[0]||null);
  if(ip&&!/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip))tiLocateIp(ip,tool,query);
}
/* Har tool result ko dekho: single run + batch dono */
var tiOrigFetch=window.fetch.bind(window);
window.fetch=function(input,init){
  var url=typeof input==='string'?input:(input&&input.url)||'';
  var promise=tiOrigFetch(input,init);
  if(/\/api\/(run\/|batch)/.test(url)){
    promise.then(function(res){
      res.clone().json().then(function(data){
        if(url.indexOf('/api/batch')>-1){
          (data.results||[]).forEach(function(r){tiScanResult(r.result,r.tool,r.query)});
        }else{
          var m=url.match(/\/api\/run\/([^?]+)(?:\?q=([^&]*))?/);
          tiScanResult(data,m?decodeURIComponent(m[1]):'',m&&m[2]?decodeURIComponent(m[2]):'');
        }
      }).catch(function(){});
    }).catch(function(){});
  }
  return promise;
};
document.addEventListener('DOMContentLoaded',tiInitMap);
if(document.readyState!=='loading')tiInitMap();
var tiGo=document.getElementById('go');
if(tiGo)tiGo.addEventListener('click',function(){tiClearPins()});
/* ---- WELCOME BOSS voice ---- */
var toast=document.createElement('div');toast.id='ti-welcome';toast.textContent='WELCOME BOSS 🦅';document.body.appendChild(toast);
var voiceBtn=document.createElement('button');voiceBtn.id='ti-voice';voiceBtn.title='Welcome voice on/off';voiceBtn.setAttribute('aria-label','Welcome voice on/off');document.body.appendChild(voiceBtn);
function muted(){try{return localStorage.getItem('ti-voice')==='off'}catch(e){return false}}
function paintVoice(){voiceBtn.textContent=muted()?'🔇':'🔊'}paintVoice();
function speakWelcome(){
  toast.classList.add('show');setTimeout(function(){toast.classList.remove('show')},3600);
  if(muted()||!('speechSynthesis' in window))return;
  try{
    speechSynthesis.cancel();
    var u=new SpeechSynthesisUtterance('Welcome Boss');u.rate=.82;u.pitch=.65;u.volume=1;
    var vs=speechSynthesis.getVoices().filter(function(v){return /^en/i.test(v.lang)});
    var deep=vs.filter(function(v){return /male|david|daniel|google uk english male/i.test(v.name)})[0]||vs[0];
    if(deep)u.voice=deep;
    speechSynthesis.speak(u);
  }catch(e){}
}
voiceBtn.addEventListener('click',function(){
  try{localStorage.setItem('ti-voice',muted()?'on':'off')}catch(e){}
  paintVoice();if(!muted())speakWelcome();
});
if(/[?&]welcome=1\b/.test(location.search)){
  history.replaceState(null,'',location.pathname);
  var spoke=false;
  function once(){if(spoke)return;spoke=true;speakWelcome();
    ['pointerdown','keydown','touchstart'].forEach(function(ev){document.removeEventListener(ev,once,true)});}
  setTimeout(once,450);
  ['pointerdown','keydown','touchstart'].forEach(function(ev){document.addEventListener(ev,once,true)});
}
/* ---- AKAZA Helper chatbot ---- */
var ANSWERS=[
 [/ip|internet protocol/i,'IP check karne ke liye:\n1. Left side se IP / Network tool choose karo\n2. Upar search box me IP likho, jaise 8.8.8.8\n3. RUN dabao\nResult neeche cards me milega — country, city, ISP sab.'],
 [/domain|website|url|site/i,'Domain check karne ke liye:\n1. Left side se Domain tool choose karo\n2. Search box me domain likho, jaise google.com\n3. RUN dabao\nResult neeche milega — DNS, registrar, age sab.'],
 [/gmail|review/i,'Gmail ke liye search box me pura Gmail likh ke RUN dabao.\nGmail Public Reviews card me public profile, web par mile mentions aur review search links aayenge.\nNote: Google Maps reviews sirf email se direct nahi milte. Agar bande ka Maps profile link mile (google.com/maps/contrib/ wala) toh woh link search box me daalo — Google Maps Reviews Profile card me uske public reviews ka link milega.'],
 [/email|mail/i,'Email check karne ke liye:\n1. Left side se Email tool choose karo\n2. Search box me pura email likho\n3. RUN dabao\nResult neeche cards me aayega. Email Deep Intel card me 90+ sources ka check milega — Gravatar, GitHub, Gerrit, HudsonRock, LeakCheck.'],
 [/username|user name|profile/i,'Username search ke liye:\n1. Left side se Username tool choose karo\n2. Search box me username likho (bina @ ke)\n3. RUN dabao\nJahan-jahan woh username mila, result me dikhega.'],
 [/phone|number|mobile/i,'Phone number check ke liye:\n1. Left side se Phone tool choose karo\n2. Search box me number country code ke saath bina space likho, jaise +919876543210\n3. RUN dabao\nPhone Deep Intel card me spam/breach check aur WhatsApp/Truecaller links milenge, map par country pin lagegi'],
 [/batch|ek saath|multiple|list/i,'Batch Search matlab ek saath bahut saari cheezein check karna.\nUpar Batch wala option kholo, har line me ek IP/domain/email likho, phir run karo. Sabke result ek saath milenge.'],
 [/case|save/i,'Cases matlab apni investigation save karna.\nResult aane ke baad Save Case se use ek case me rakho, phir Cases khol ke kabhi bhi wapas dekh sakte ho.'],
 [/result|kahan|kidhar|output/i,'Result hamesha search box ke neeche bade area me cards ki form me aata hai.\nRUN dabane ke baad thoda wait karo, cards ek-ek karke bharte hain.'],
 [/map|pin|location|globe/i,'Neeche wala Result Location Map OpenStreetMap hai.\nKisi bhi tool ke result me location mili — IP ka sheher, phone ka country, profile ki location — to woh wahan apne aap pin ho jati hai. Pin par click karne se detail dikhti hai.'],
 [/password|login|logout/i,'Ye dashboard password se protected hai.\nKaam ho jaye toh Logout kar do, phir bina password kuch nahi khulega. Password kisi ke saath share mat karo.'],
 [/search|kaise|use|chalau|start|run/i,'Use karna bahut easy hai Boss:\n1. Left side se tool choose karo\n2. Upar bade search box me IP / domain / email / username likho\n3. RUN dabao\n4. Result neeche milega 🦅']
];
var FALLBACK='Samajh nahi aaya Boss 🙏 Neeche wale button dabao ya aise pucho:\n"IP kaise check karu?"\n"Domain search kaise karu?"\n"Result kahan milega?"';
var btn=document.createElement('button');btn.id='ti-chat-btn';btn.textContent='💬 Help / Madad';document.body.appendChild(btn);
var panel=document.createElement('div');panel.id='ti-chat';
panel.innerHTML='<div class="ti-chat-head"><span>🦅 AKAZA HELPER</span><button id="ti-chat-x" aria-label="Close">✕</button></div><div id="ti-msgs"></div><div class="ti-chips"></div><form class="ti-chat-form"><input id="ti-chat-in" placeholder="Yahan pucho… jaise IP kaise check karu?" autocomplete="off"><button type="submit">➤</button></form>';
document.body.appendChild(panel);
var msgs=panel.querySelector('#ti-msgs'),chips=panel.querySelector('.ti-chips'),input=panel.querySelector('#ti-chat-in');
function add(text,who){var d=document.createElement('div');d.className='ti-msg '+who;d.textContent=text;msgs.appendChild(d);msgs.scrollTop=msgs.scrollHeight;}
function answer(q){for(var i=0;i<ANSWERS.length;i++){if(ANSWERS[i][0].test(q))return ANSWERS[i][1];}return FALLBACK;}
function ask(q){add(q,'me');setTimeout(function(){add(answer(q),'bot')},280);}
['Search kaise karu?','IP kaise check karu?','Domain search?','Email / Username?','Result kahan milega?','Batch search kya hai?','Cases kya hai?'].forEach(function(c){
  var b=document.createElement('button');b.type='button';b.textContent=c;b.addEventListener('click',function(){ask(c)});chips.appendChild(b);
});
var greeted=false;
btn.addEventListener('click',function(){
  panel.classList.toggle('open');
  if(panel.classList.contains('open')&&!greeted){greeted=true;add('Welcome Boss 🦅 Main AKAZA Helper hu.\nKuch use karna na aaye toh yahin puch lo — search, IP, domain, result, sab bata dunga.','bot');}
  if(panel.classList.contains('open'))input.focus();
});
panel.querySelector('#ti-chat-x').addEventListener('click',function(){panel.classList.remove('open')});
panel.querySelector('form').addEventListener('submit',function(e){e.preventDefault();var q=input.value.trim();if(!q)return;input.value='';ask(q);});
})();

/* Case Investigation dashboard link */
(function(){var a=document.createElement('a');a.href='/cases';a.textContent='🗂 Cases';a.title='Case Investigation Dashboard';
a.style.cssText='position:fixed;left:14px;bottom:64px;z-index:9998;background:rgba(20,24,34,.82);color:#fff;border:1px solid rgba(255,255,255,.25);padding:10px 14px;border-radius:999px;font:700 14px system-ui;text-decoration:none;backdrop-filter:blur(10px);box-shadow:0 10px 30px rgba(0,0,0,.45)';
document.body.appendChild(a);})();
