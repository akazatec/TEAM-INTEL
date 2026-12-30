
(function(){
"use strict";
/* ---- map pins + radar ---- */
var wrap=document.getElementById('globe-wrap');
if(wrap&&!wrap.querySelector('.ti-pin')){
  var radar=document.createElement('div');radar.className='ti-radar';wrap.appendChild(radar);
  var title=document.createElement('div');title.className='ti-map-title';title.innerHTML='<b>🦅 LIVE INTEL MAP</b> &nbsp;<span>● TRACKING</span>';wrap.appendChild(title);
  var svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('class','ti-arcs');svg.setAttribute('viewBox','0 0 1000 420');svg.setAttribute('preserveAspectRatio','none');
  svg.innerHTML='<path d="M690 190 Q560 60 470 150" fill="none" stroke="rgba(255,46,77,.65)" stroke-width="2" stroke-dasharray="6 7"/><path d="M690 190 Q820 90 880 250" fill="none" stroke="rgba(140,190,255,.6)" stroke-width="2" stroke-dasharray="6 7"/><path d="M690 190 Q430 300 190 170" fill="none" stroke="rgba(255,255,255,.45)" stroke-width="2" stroke-dasharray="6 7"/>';
  wrap.appendChild(svg);
  [['KOLKATA',69,45],['DELHI',66,40],['DUBAI',59,42],['LONDON',47,32],['NEW YORK',22,40],['SINGAPORE',76,60]].forEach(function(p){
    var d=document.createElement('div');d.className='ti-pin';d.style.left=p[1]+'%';d.style.top=p[2]+'%';d.innerHTML='<i></i><b>'+p[0]+'</b>';wrap.appendChild(d);
  });
}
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
 [/email|mail/i,'Email check karne ke liye:\n1. Left side se Email tool choose karo\n2. Search box me pura email likho\n3. RUN dabao\nResult neeche cards me aayega.'],
 [/username|user name|profile/i,'Username search ke liye:\n1. Left side se Username tool choose karo\n2. Search box me username likho (bina @ ke)\n3. RUN dabao\nJahan-jahan woh username mila, result me dikhega.'],
 [/phone|number|mobile/i,'Phone number check ke liye:\n1. Left side se Phone tool choose karo\n2. Search box me number country code ke saath likho, jaise +91...\n3. RUN dabao'],
 [/batch|ek saath|multiple|list/i,'Batch Search matlab ek saath bahut saari cheezein check karna.\nUpar Batch wala option kholo, har line me ek IP/domain/email likho, phir run karo. Sabke result ek saath milenge.'],
 [/case|save/i,'Cases matlab apni investigation save karna.\nResult aane ke baad Save Case se use ek case me rakho, phir Cases khol ke kabhi bhi wapas dekh sakte ho.'],
 [/result|kahan|kidhar|output/i,'Result hamesha search box ke neeche bade area me cards ki form me aata hai.\nRUN dabane ke baad thoda wait karo, cards ek-ek karke bharte hain.'],
 [/map|pin|location|globe/i,'Upar wala bada panel Live Intel Map hai — pins location dikhate hain.\nJab kisi result me location/coords milte hain, woh map par pin ho jata hai.'],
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
