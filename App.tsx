import React, { useEffect, useRef, useState } from "react";
import { Search, ChevronDown, Copy, Check, Sparkles, Gamepad2, Globe, Smartphone, Send, Mail, Github, Shield, Swords, MapPin, BatteryCharging, Wand2, Rocket, Trophy } from "lucide-react";
const flameUrl = "/assets/hero-karakter-mor-aura.webp";
const cityUrl = "/assets/anime-sehir-gece.webp";

type Episode = { id:number; title:string; cat:"Uygulama"|"Web"|"Oyun"|"Araç"; icon:React.ReactNode; short:string; long:string; tech:string[] };
const episodes: Episode[] = [
  {id:1,title:"BetaLink",cat:"Uygulama",icon:<Smartphone/>,short:"Uygulama geliştiricileri ve kapalı test kullanıcılarını buluşturan platform.",long:"BetaLink, Android geliştiricilerinin kapalı test süreçlerini düzenlemesine ve test kullanıcılarıyla buluşmasına yardımcı olur.",tech:["Android","Supabase","Kapalı Test"]},
  {id:2,title:"Varlık Merkezi",cat:"Web",icon:<Globe/>,short:"Dijital varlıkları tek noktadan izlemek için geliştirilen web paneli.",long:"Varlık Merkezi; web sitesi, domain ve diğer dijital varlıkların durumunu takip etmeye yönelik bir kontrol paneli projesidir.",tech:["Web","Güvenlik","İzleme"]},
  {id:3,title:"HzShield",cat:"Uygulama",icon:<Shield/>,short:"DNS tabanlı reklam, takipçi ve zararlı alan adı engelleme uygulaması.",long:"HzShield, Android Private DNS ve yerel VPN seçenekleriyle reklamları, takipçileri ve zararlı alan adlarını filtrelemeyi hedefler.",tech:["Android","Kotlin","DNS"]},
  {id:4,title:"Servisim",cat:"Uygulama",icon:<MapPin/>,short:"Servis ve araç süreçlerini kolaylaştırmaya yönelik yönetim uygulaması.",long:"Servisim; servis işletmeleri için araç, sürücü ve operasyon yönetimini kolaylaştırmayı amaçlayan bir projedir. Harita entegrasyonu geliştirme planındadır.",tech:["Android","Operasyon","Harita"]},
  {id:5,title:"ApkRise",cat:"Web",icon:<Rocket/>,short:"Yeni uygulamaları keşfetme ve geliştiricileri test kullanıcılarıyla buluşturma platformu.",long:"ApkRise, yayınlanmış uygulamaların keşfedilmesini ve geliştirme aşamasındaki uygulamaların test kullanıcılarına ulaşmasını kolaylaştırır.",tech:["Web","Uygulama Keşfi","Topluluk"]},
  {id:6,title:"Piksel Savaşları",cat:"Oyun",icon:<Swords/>,short:"Geliştirme aşamasındaki 2D aksiyon ve savunma oyunu.",long:"Piksel Savaşları, farklı yönlerden gelen dalgalara karşı refleks ve strateji gerektiren bir oyun fikridir.",tech:["Unity","2D","Oyun"]},
];
const skills = [
  {name:"Android Geliştirme",desc:"Kotlin, Jetpack Compose ve mobil ürünler"},
  {name:"Web Geliştirme",desc:"Modern arayüzler ve web uygulamaları"},
  {name:"Backend & Veri",desc:"Supabase, API ve veritabanı akışları"},
  {name:"Ürün Tasarımı",desc:"Kullanıcı deneyimi ve arayüz tasarımı"},
  {name:"Oyun Geliştirme",desc:"2D oyun mantığı ve prototipleme"},
];
const typeLines = ["Bir fikri alıyorum > kodluyorum > yayına çıkarıyorum...", "Karanlık ekran. Bir ışık yanıyor. Yeni bölüm başlıyor.", "Telefon elimde, fikir evrende. Kod benim kılıcım."];
const shootingStars = [
  {top:"9%",left:"72%",delay:"0s"},
  {top:"18%",left:"48%",delay:"1.4s"},
  {top:"6%",left:"24%",delay:"2.6s"},
  {top:"28%",left:"86%",delay:"3.5s"},
  {top:"38%",left:"12%",delay:"1.1s"},
  {top:"14%",left:"60%",delay:"4.3s"},
];
const embers = Array.from({length:14},(_,i)=>({left:`${8+((i*61)%82)}%`,size:3+((i*7)%5),delay:`${(i*0.55)%4.6}s`,duration:`${3.8+((i*13)%18)/10}s`}));

export default function App(){
  const [power,setPower]=useState<"purple"|"blue">("purple");
  const [filter,setFilter]=useState("Tümü");
  const [query,setQuery]=useState("");
  const [open,setOpen]=useState<number|null>(null);
  const [copied,setCopied]=useState(false);
  const [form,setForm]=useState({name:"",message:""});
  const [formState,setFormState]=useState<{type:"ok"|"err"|"";text:string}>({type:"",text:""});
  const [typeIdx,setTypeIdx]=useState(0);
  const [typed,setTyped]=useState("");
  const cursorRef=useRef<HTMLDivElement>(null);
  const canvasRef=useRef<HTMLCanvasElement>(null);
  const skillsRef=useRef<HTMLDivElement>(null);

  useEffect(()=>{
    const move=(e:MouseEvent)=>{ if(cursorRef.current) cursorRef.current.style.transform=`translate(${e.clientX-160}px,${e.clientY-160}px)`; };
    window.addEventListener("mousemove",move); return ()=>window.removeEventListener("mousemove",move);
  },[]);
  useEffect(()=>{
    const canvas=canvasRef.current; if(!canvas) return; const ctx=canvas.getContext("2d"); if(!ctx) return;
    let raf=0; let w=0,h=0; const pts=Array.from({length:90},()=>({x:Math.random(),y:Math.random(),s:Math.random()*2+.4,v:Math.random()*.0004+.00015,a:Math.random()*.7+.2}));
    const resize=()=>{ w=canvas.width=innerWidth; h=canvas.height=innerHeight; }; resize(); window.addEventListener("resize",resize);
    const draw=()=>{ ctx.clearRect(0,0,w,h); pts.forEach(p=>{ p.y-=p.v; if(p.y<0)p.y=1; const x=p.x*w,y=p.y*h; ctx.beginPath(); ctx.arc(x,y,p.s,0,Math.PI*2); ctx.fillStyle=p.s>1.4?`rgba(255,46,154,${p.a})`:`rgba(139,92,255,${p.a})`; ctx.fill(); }); raf=requestAnimationFrame(draw); };
    draw(); return ()=>{cancelAnimationFrame(raf); window.removeEventListener("resize",resize)};
  },[]);
  useEffect(()=>{ const line=typeLines[typeIdx]; let i=0; let pause=0; setTyped(""); const id=window.setInterval(()=>{ i++; setTyped(line.slice(0,i)); if(i>=line.length){ window.clearInterval(id); pause=window.setTimeout(()=>setTypeIdx((typeIdx+1)%typeLines.length),2600); } },34); return ()=>{ window.clearInterval(id); window.clearTimeout(pause); }; },[typeIdx]);

  const filtered=episodes.filter(e=>(filter==="Tümü"||e.cat===filter)&&(e.title+" "+e.short).toLowerCase().includes(query.toLowerCase()));
  const tilt=(e:React.MouseEvent<HTMLElement>)=>{ const el=e.currentTarget; const r=el.getBoundingClientRect(); const x=(e.clientX-r.left)/r.width-.5, y=(e.clientY-r.top)/r.height-.5; el.style.transform=`perspective(900px) rotateX(${(-y*8).toFixed(2)}deg) rotateY(${(x*10).toFixed(2)}deg) translateY(-5px)`; };
  const untilt=(e:React.MouseEvent<HTMLDivElement>)=>{ e.currentTarget.style.transform=""; };
  const copyMail=async()=>{ try{ await navigator.clipboard.writeText("merhaba@dacweb.tr"); setCopied(true); window.setTimeout(()=>setCopied(false),2200); } catch { window.location.href="mailto:merhaba@dacweb.tr"; } };
  const sendMessage=(e:React.FormEvent)=>{ e.preventDefault(); if(!form.name.trim()||!form.message.trim()){ setFormState({type:"err",text:"Lütfen isim ve mesaj alanlarını doldur."}); return; } const subject=encodeURIComponent("dacweb.tr iletişim formu"); const body=encodeURIComponent(`İsim: ${form.name.trim()}\n\nMesaj:\n${form.message.trim()}`); setFormState({type:"ok",text:"E-posta uygulaman açılıyor. Mesajın oradan gönderilecek."}); window.location.href=`mailto:merhaba@dacweb.tr?subject=${subject}&body=${body}`; };

  return <div data-safe-area-inset-root data-power={power} className="min-h-[100dvh] w-full overflow-x-clip bg-[var(--bg)] text-[var(--ink)]" style={{boxSizing:"border-box",paddingTop:"var(--safe-area-inset-top)"}}>
    <canvas ref={canvasRef} className="pointer-events-none fixed inset-0 z-0 opacity-80" aria-hidden="true" />
    <div ref={cursorRef} className="pointer-events-none fixed left-0 top-0 z-[3] hidden h-[320px] w-[320px] rounded-full opacity-40 blur-3xl transition-transform duration-300 ease-out md:block" style={{background:"radial-gradient(circle, rgba(139,92,255,.45), rgba(46,157,255,.12) 45%, transparent 70%)"}} />
    <div className="pointer-events-none fixed inset-0 z-0 overflow-hidden" aria-hidden="true"><div className="aura1 absolute -left-24 top-[12%] h-[420px] w-[420px] rounded-full bg-[var(--aura-1)] opacity-25 blur-[110px]" /><div className="aura2 absolute right-[-100px] top-[48%] h-[380px] w-[380px] rounded-full bg-[var(--aura-2)] opacity-20 blur-[110px]" /><div className="absolute bottom-[5%] left-[38%] h-[260px] w-[260px] rounded-full bg-[var(--aura-3)] opacity-15 blur-[100px]" /><div className="absolute inset-0 opacity-[.13]" style={{backgroundImage:"linear-gradient(rgba(139,92,255,.25) 1px, transparent 1px), linear-gradient(90deg, rgba(139,92,255,.25) 1px, transparent 1px)",backgroundSize:"56px 56px",maskImage:"radial-gradient(circle at 50% 20%, black, transparent 75%)"}} /></div>

    <header data-safe-area-sticky-top className="sticky z-40 border-b border-white/10 bg-[#07040F]/80 backdrop-blur-xl" style={{top:"var(--safe-area-inset-top)"}}>
      <div className="mx-auto flex max-w-[1280px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <a href="#top" className="flex items-center gap-2.5"><span className="grid h-10 w-10 place-items-center rounded-xl bg-gradient-to-br from-[#8B5CFF] to-[#FF2E9A] font-display text-lg font-black shadow-[0_0_28px_rgba(139,92,255,.6)]">D</span><span><span className="block font-display text-lg leading-none font-black tracking-tight">dacweb<span className="text-[#FF2E9A]">.tr</span></span><span className="font-mono2 text-[9px] tracking-[.18em] text-white/55">DIGITAL APP &amp; CLOUD WEB</span></span></a>
        <nav className="order-3 flex w-full items-center justify-center gap-1 text-xs font-semibold sm:order-2 sm:w-auto sm:text-sm sm:gap-2">
          <a href="#bolumler" className="rounded-full px-3 py-2 hover:bg-white/10">Bölümler</a><a href="#gucler" className="rounded-full px-3 py-2 hover:bg-white/10">Güçler</a><a href="#gorev" className="rounded-full px-3 py-2 hover:bg-white/10">Görev</a><a href="#iletisim" className="rounded-full px-3 py-2 hover:bg-white/10">İletişim</a>
        </nav>
        <button onClick={()=>setPower(p=>p==="purple"?"blue":"purple")} className="neon-btn order-2 rounded-full px-3 py-2.5 font-mono2 text-[11px] font-extrabold sm:order-3 sm:px-4 sm:text-xs"><span className="mr-2 inline-block h-2 w-2 rounded-full bg-white" style={{animation:"pulseDot 1.6s infinite"}} />GÜÇ MODU: {power==="purple"?"MOR":"MAVİ"}</button>
      </div>
    </header>

    <main id="top" className="relative z-10">
      <section className="relative overflow-hidden">
        <div className="absolute inset-0" aria-hidden="true">
          <img src={flameUrl} alt="" className="h-full w-full object-cover object-center" />
          <div className="absolute inset-0 bg-[#07040F]/40" />
          <div className="absolute inset-0" style={{background:"linear-gradient(180deg, rgba(7,4,15,.42) 0%, rgba(7,4,15,.18) 38%, rgba(7,4,15,.34) 72%, rgba(7,4,15,.96) 100%), linear-gradient(90deg, rgba(7,4,15,.48) 0%, rgba(7,4,15,.08) 46%, rgba(7,4,15,.18) 100%)"}} />
        </div>

        <div className="pointer-events-none absolute inset-0 overflow-hidden" aria-hidden="true">
          {shootingStars.map((s,i)=><span key={i} className="shooting-star" style={{top:s.top,left:s.left,animationDelay:s.delay}} />)}
          <span className="flame-orb left-[16%] top-[58%] h-[110px] w-[110px] sm:left-[27%] sm:top-[56%] sm:h-[150px] sm:w-[150px]" />
          <span className="flame-core left-[16%] top-[58%] h-[42px] w-[42px] sm:left-[27%] sm:top-[56%] sm:h-[58px] sm:w-[58px]" style={{transform:"translate(-50%,-50%)"}} />
          <span className="flame-orb left-[82%] top-[54%] h-[110px] w-[110px] sm:left-[74%] sm:top-[52%] sm:h-[150px] sm:w-[150px]" style={{animationDelay:"-.9s"}} />
          <span className="flame-core left-[82%] top-[54%] h-[42px] w-[42px] sm:left-[74%] sm:top-[52%] sm:h-[58px] sm:w-[58px]" style={{transform:"translate(-50%,-50%)",animationDelay:"-.6s"}} />
          {embers.map((e,i)=><span key={i} className="ember" style={{left:e.left,width:e.size,height:e.size,animationDelay:e.delay,animationDuration:e.duration}} />)}
        </div>

        <div className="relative mx-auto flex min-h-[92dvh] max-w-[1280px] flex-col justify-center px-4 pb-14 pt-10 sm:px-6 lg:min-h-[calc(100dvh-72px)]">
          <div className="rise relative max-w-[820px]">
            <div className="vertical-jp absolute -left-1 top-16 hidden text-xs text-[#8B5CFF] xl:block">デジタル・クリエイター</div>
            <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-[#FF2E9A]/50 bg-black/35 px-3 py-1.5 font-mono2 text-[10px] font-bold tracking-wider text-[#FF9BD0] backdrop-blur-sm sm:text-xs"><span className="h-2 w-2 rounded-full bg-[#FF2E9A]" style={{animation:"pulseDot 1.5s infinite"}} />YENİ BÖLÜM YAYINDA - SEZON 2026</div>
            <h1 className="hero-title display text-[clamp(3rem,10vw,7.2rem)]"><span className="block text-white drop-shadow-[0_0_28px_rgba(139,92,255,.3)]">FİKİRDEN</span><span className="grad-text block" style={{filter:"drop-shadow(0 0 24px rgba(255,122,26,.52)) drop-shadow(0 6px 22px rgba(0,0,0,.6))"}}>EFSANEYE.</span></h1>
            <p className="caret mt-6 min-h-[58px] max-w-[620px] font-mono2 text-sm leading-6 text-white drop-shadow-[0_2px_10px_rgba(0,0,0,.9)] sm:min-h-[48px] sm:text-base" aria-live="polite">{typed}</p>
            <p className="mt-3 max-w-[600px] text-base leading-7 text-white drop-shadow-[0_2px_10px_rgba(0,0,0,.9)] sm:text-lg">Uygulama, web ve oyun fikirlerini tasarımdan ürüne dönüştüren bağımsız yazılım stüdyosu.</p>
            <div className="mt-7 flex flex-wrap gap-3"><a href="#bolumler" className="neon-btn rounded-full px-6 py-3.5 text-sm font-bold">▶ Bölümleri İzle</a><a href="#gucler" className="ghost-btn rounded-full bg-black/25 px-6 py-3.5 text-sm font-bold backdrop-blur-sm">⚡ Gücümü Gör</a></div>
            <div className="mt-9 grid max-w-[580px] grid-cols-3 gap-2 sm:gap-3"><div className="rounded-2xl border border-white/10 bg-black/35 p-3 text-center backdrop-blur-sm sm:p-4"><Smartphone className="mx-auto h-5 w-5 text-[#FF2E9A]" /><div className="mt-2 text-[10px] font-bold tracking-widest text-white/80 sm:text-xs">MOBİL</div></div><div className="rounded-2xl border border-white/10 bg-black/35 p-3 text-center backdrop-blur-sm sm:p-4"><Globe className="mx-auto h-5 w-5 text-[#2E9DFF]" /><div className="mt-2 text-[10px] font-bold tracking-widest text-white/80 sm:text-xs">WEB</div></div><div className="rounded-2xl border border-white/10 bg-black/35 p-3 text-center backdrop-blur-sm sm:p-4"><Gamepad2 className="mx-auto h-5 w-5 text-[#B79CFF]" /><div className="mt-2 text-[10px] font-bold tracking-widest text-white/80 sm:text-xs">OYUN</div></div></div>
          </div>
        </div>
        <div className="relative border-y border-[#8B5CFF]/30 bg-[#0B061B] px-4 py-3"><p className="mx-auto flex max-w-[1280px] flex-wrap items-center justify-center gap-x-3 gap-y-1 text-center font-display text-[11px] font-bold tracking-[.18em] text-white/75 sm:text-sm"><span>YENİ UYGULAMA</span><span className="text-[#FF2E9A]">•</span><span>YENİ FİKİR</span><span className="text-[#FF2E9A]">•</span><span>YENİ BÖLÜM</span><span className="text-[#FF2E9A]">•</span><span>DACWEB.TR</span><span className="text-[#FF2E9A]">•</span><span>ANIME</span><span className="text-[#FF2E9A]">•</span><span>CODE</span><span className="text-[#FF2E9A]">•</span><span>FİKİRDEN EFSANEYE</span></p></div>
      </section>

      <section id="bolumler" className="mx-auto max-w-[1280px] scroll-mt-24 px-4 py-16 sm:px-6 sm:py-24">
        <div className="flex flex-wrap items-end justify-between gap-5"><div><h2 className="display text-[clamp(2.2rem,6vw,4.4rem)]">BÖLÜMLER <span className="grad-text">物語</span></h2><p className="mt-3 text-base text-[var(--muted)]">Her proje bir anime bölümü gibi.</p></div><div className="relative w-full max-w-sm"><Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-white/50" /><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Bölüm ara: BetaLink, oyun..." className="w-full rounded-full border border-white/15 bg-black/30 py-3 pl-10 pr-4 text-sm placeholder:text-white/35" /></div></div>
        <div className="mt-7 flex flex-wrap gap-2">{["Tümü","Uygulama","Web","Oyun","Araç"].map(c=><button key={c} onClick={()=>setFilter(c)} className={`pill rounded-full px-4 py-2 text-xs font-bold sm:text-sm ${filter===c?"active":""}`}>{c}</button>)}</div>
        <div className="mt-8 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((ep,i)=><article key={ep.id} onMouseMove={tilt} onMouseLeave={untilt} className="card glass relative overflow-hidden rounded-3xl p-5">
            <div className="flex items-start justify-between"><span className="font-mono2 text-xs tracking-[.2em] text-[#B79CFF]">EP.{String(ep.id).padStart(2,"0")}</span><span className="rounded-full border border-white/15 bg-white/5 px-3 py-1.5 text-[10px] font-bold text-white/75">{ep.cat}</span></div>
            <div className="mt-7 flex h-16 w-16 items-center justify-center rounded-2xl bg-gradient-to-br from-[#8B5CFF]/30 to-[#FF2E9A]/20 text-3xl text-[#D7C8FF] [&>svg]:h-8 [&>svg]:w-8">{ep.icon}</div>
            <h3 className="mt-4 font-display text-xl font-bold leading-tight">{ep.title}</h3><p className="mt-2 min-h-[42px] text-sm leading-6 text-white/65 [overflow-wrap:anywhere]">{ep.short}</p>
            
            <div className="mt-4 flex flex-wrap gap-1.5">{ep.tech.map(t=><span key={t} className="rounded-full bg-white/7 px-2 py-1 text-[10px] text-white/65">{t}</span>)}</div>
            {open===ep.id && <div className="mt-5 border-t border-white/10 pt-4"><p className="text-sm leading-6 text-white/75 [overflow-wrap:anywhere]">{ep.long}</p></div>}
            <button onClick={()=>setOpen(open===ep.id?null:ep.id)} className="mt-5 flex w-full items-center justify-between rounded-xl bg-white/5 px-3 py-2.5 text-xs font-bold hover:bg-white/10" aria-expanded={open===ep.id}><span>{open===ep.id?"Bölümü kapat":"Bölüm detayını aç"}</span><ChevronDown className={`h-4 w-4 transition-transform ${open===ep.id?"rotate-180":""}`} /></button>
          </article>)}
        </div>
        {filtered.length===0 && <p className="mt-10 rounded-2xl border border-white/10 p-6 text-center text-white/60">Bu filtreye uyan bölüm bulunamadı.</p>}
        <p className="mt-4 text-right font-mono2 text-[10px] tracking-widest text-white/35">TOPLAM {episodes.length} BÖLÜM</p>
      </section>

      <section id="gucler" className="relative overflow-hidden border-y border-white/10 bg-[#0B061B]/70 py-16 sm:py-24">
        <div className="mx-auto grid max-w-[1280px] gap-10 px-4 sm:px-6 lg:grid-cols-[1.2fr_.8fr]">
          <div ref={skillsRef}><div className="flex items-end gap-3"><h2 className="display text-[clamp(2.2rem,6vw,4.4rem)]">GÜÇLERİM</h2><span className="mb-2 text-4xl text-[#FF2E9A]">能力</span></div><p className="mt-3 text-[var(--muted)]">Seviye atlamak tesadüf değil; her gece yeni bir bölüm yazılıyor.</p>
            <div className="mt-9 grid gap-3 sm:grid-cols-2">{skills.map(s=><div key={s.name} className="glass rounded-2xl p-4"><h3 className="font-display text-sm font-bold">{s.name}</h3><p className="mt-2 text-sm leading-6 text-white/60">{s.desc}</p></div>)}</div>
          </div>
          <div className="grid content-start gap-4">
            <div className="glass rounded-3xl p-5"><Rocket className="text-[#FF2E9A]" /><h3 className="mt-3 font-display text-lg font-bold">Hız</h3><p className="mt-1 text-sm text-white/65">Fikirden yayına 1 gece.</p></div>
            <div className="glass rounded-3xl p-5"><BatteryCharging className="text-[#2E9DFF]" /><h3 className="mt-3 font-display text-lg font-bold">Dayanıklılık</h3><p className="mt-1 text-sm text-white/65">Telefonda kodlama.</p></div>
            <div className="glass rounded-3xl p-5"><Wand2 className="text-[#8B5CFF]" /><h3 className="mt-3 font-display text-lg font-bold">Özel Güç</h3><p className="mt-1 text-sm text-white/65">Viral fikir bulma.</p></div>
          </div>
        </div>
      </section>

      <section id="gorev" className="mx-auto max-w-[1280px] px-4 py-16 sm:px-6 sm:py-24">
        <h2 className="display text-[clamp(2.2rem,6vw,4.4rem)]">ÜRETİM <span className="grad-text">DÖNGÜSÜ</span></h2>
        <p className="mt-3 max-w-2xl text-[var(--muted)]">Bir fikri kullanılabilir ürüne dönüştürürken izlenen sade yol.</p>
        <div className="mt-8 grid gap-4 md:grid-cols-3">
          {[{n:"01",t:"Fikir",d:"İhtiyacı ve çözülmesi gereken problemi netleştir."},{n:"02",t:"Geliştirme",d:"Arayüzü, uygulama mantığını ve veri akışını kur."},{n:"03",t:"İyileştirme",d:"Gerçek kullanım geri bildirimleriyle ürünü geliştir."}].map(item=><article key={item.n} className="glass rounded-3xl p-6"><span className="font-mono2 text-xs tracking-widest text-[#FF9BD0]">{item.n}</span><h3 className="mt-4 font-display text-xl font-bold">{item.t}</h3><p className="mt-3 text-sm leading-6 text-white/65">{item.d}</p></article>)}
        </div>
      </section>

      <section id="iletisim" className="relative overflow-hidden border-t border-white/10">
        <img src={cityUrl} alt="" aria-hidden="true" className="absolute inset-0 h-full w-full object-cover opacity-35" /><div className="absolute inset-0 bg-gradient-to-b from-[#07040F] via-[#07040F]/78 to-[#07040F]" />
        <div className="relative mx-auto max-w-[1280px] px-4 py-16 sm:px-6 sm:py-24"><div className="max-w-3xl"><h2 className="display text-[clamp(2.3rem,7vw,5.2rem)]">LONCAYA <span className="grad-text">KATIL</span></h2><p className="mt-4 text-xl text-white/75">Birlikte bir bölüm yazalım mı?</p></div>
          <div className="mt-10 grid gap-5 lg:grid-cols-2">
            <div className="space-y-3"><button onClick={copyMail} className="glass flex w-full items-center justify-between rounded-2xl p-4 text-left hover:border-[#FF2E9A]/60"><span className="flex items-center gap-3"><Mail className="text-[#FF2E9A]" /><span><span className="block text-sm font-bold">E-posta Kopyala</span><span className="text-xs text-white/55 [overflow-wrap:anywhere]">merhaba@dacweb.tr</span></span></span>{copied?<Check className="text-emerald-400" />:<Copy className="h-4 w-4" />}</button>{copied && <p className="pl-1 text-sm font-bold text-emerald-300">Kopyalandı!</p>}
              
              
              <a href="https://github.com/hz-yazilim" target="_blank" rel="noreferrer" className="glass flex items-center gap-3 rounded-2xl p-4 hover:border-white/40"><Github className="text-white" /><span className="text-sm font-bold">GitHub</span><span className="ml-auto text-xs text-white/45">hz-yazilim</span></a>
              <p className="pt-2 text-xs leading-5 text-white/50">Form gönderildiğinde e-posta uygulaman açılır; mesajın e-posta üzerinden gönderilir.</p>
            </div>
            <form onSubmit={sendMessage} className="glass rounded-[1.8rem] p-5 sm:p-6"><label htmlFor="contact-name" className="mb-2 block font-mono2 text-xs font-bold tracking-widest text-white/60">İSİM</label><input id="contact-name" required autoComplete="name" value={form.name} onChange={e=>setForm({...form,name:e.target.value})} className="w-full rounded-xl border border-white/15 bg-black/30 px-4 py-3 text-sm" placeholder="Adın" /><label htmlFor="contact-message" className="mb-2 mt-5 block font-mono2 text-xs font-bold tracking-widest text-white/60">MESAJ</label><textarea id="contact-message" required value={form.message} onChange={e=>setForm({...form,message:e.target.value})} rows={5} className="w-full resize-none rounded-xl border border-white/15 bg-black/30 px-4 py-3 text-sm [overflow-wrap:anywhere]" placeholder="Mesajını yaz..." /><button className="neon-btn mt-5 flex w-full items-center justify-center gap-2 rounded-full py-4 text-sm font-black">E-POSTA İLE GÖNDER <Send className="h-4 w-4" /></button>{formState.text && <p role="status" className={`mt-3 text-center text-sm font-bold ${formState.type==="ok"?"text-emerald-300":"text-[#FF9BD0]"}`}>{formState.text}</p>}</form>
          </div>
        </div>
      </section>
    </main>
    <footer className="relative z-10 overflow-hidden border-t border-white/10"><img src={cityUrl} alt="" aria-hidden="true" className="absolute inset-0 h-full w-full object-cover opacity-25" /><div className="absolute inset-0 bg-[#07040F]/72" /><div className="relative mx-auto flex max-w-[1280px] flex-wrap items-center justify-between gap-3 px-4 py-7 sm:px-6"><span className="font-display text-sm font-black">dacweb<span className="text-[#FF2E9A]">.tr</span> © 2026</span><p className="text-xs text-white/60">Digital App &amp; Cloud Web • Dijital ürünler ve yazılım geliştirme.</p><span className="flex items-center gap-2 font-mono2 text-[10px] tracking-widest text-white/50"><Sparkles className="h-3.5 w-3.5 text-[#FFD23F]" /> SEZON 2026 • 冒険</span></div></footer>
  </div>;
}
