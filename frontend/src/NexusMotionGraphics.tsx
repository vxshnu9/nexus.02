import {useEffect, useRef, useState} from 'react';
import {motion, useReducedMotion} from 'framer-motion';
import {ShieldCheck, Activity, Orbit, RadioTower, Pause, Play} from 'lucide-react';

/** Lightweight 2D canvas telemetry + CSS 3D security core. No remote assets or WebGL required. */
export default function NexusMotionGraphics(){
  const canvasRef=useRef<HTMLCanvasElement|null>(null);
  const reduced=useReducedMotion();
  const [playing,setPlaying]=useState(true);
  const isPaused=Boolean(reduced)||!playing;
  useEffect(()=>{
    const canvas=canvasRef.current; if(!canvas) return;
    const ctx=canvas.getContext('2d'); if(!ctx) return;
    let raf=0, width=0, height=0, tick=0;
    const pointer={x:-1000,y:-1000};
    const points=Array.from({length:54},(_,i)=>({x:((i*73)%997)/997,y:((i*137)%991)/991,phase:i*.71,speed:.15+(i%5)*.035,size:1+(i%3)*.45}));
    const resize=()=>{const r=canvas.getBoundingClientRect();const dpr=Math.min(window.devicePixelRatio||1,1.6);width=r.width;height=r.height;canvas.width=Math.max(1,Math.floor(width*dpr));canvas.height=Math.max(1,Math.floor(height*dpr));ctx.setTransform(dpr,0,0,dpr,0,0)};
    const draw=()=>{tick+=reduced?0:.006;ctx.clearRect(0,0,width,height);const coords=points.map((p,i)=>({x:p.x*width+Math.sin(tick*p.speed+p.phase)*9,y:p.y*height+Math.cos(tick*p.speed+p.phase)*8,p}));
      for(let i=0;i<coords.length;i++){for(let j=i+1;j<coords.length;j++){const a=coords[i],b=coords[j],dx=a.x-b.x,dy=a.y-b.y,d=Math.hypot(dx,dy);if(d<105){ctx.strokeStyle=`rgba(133,159,255,${(1-d/105)*.20})`;ctx.lineWidth=.7;ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke()}}}
      coords.forEach(({x,y,p},i)=>{const pulse=.5+.5*Math.sin(tick*1.6+p.phase);ctx.beginPath();ctx.arc(x,y,p.size+(reduced?0:pulse*1.2),0,Math.PI*2);ctx.fillStyle=i%7===0?'rgba(103,235,218,.82)':'rgba(166,151,255,.65)';ctx.fill();const d=Math.hypot(x-pointer.x,y-pointer.y);if(d<90){ctx.beginPath();ctx.arc(x,y,3.5,0,Math.PI*2);ctx.fillStyle='rgba(126,238,223,.75)';ctx.fill()}});
      if(!isPaused) raf=requestAnimationFrame(draw);
    };
    const onMove=(e:PointerEvent)=>{const r=canvas.getBoundingClientRect();pointer.x=e.clientX-r.left;pointer.y=e.clientY-r.top};
    const onLeave=()=>{pointer.x=-1000;pointer.y=-1000};
    resize();draw();window.addEventListener('resize',resize);canvas.addEventListener('pointermove',onMove);canvas.addEventListener('pointerleave',onLeave);
    return()=>{cancelAnimationFrame(raf);window.removeEventListener('resize',resize);canvas.removeEventListener('pointermove',onMove);canvas.removeEventListener('pointerleave',onLeave)};
  },[reduced,isPaused]);
  return <div className={'nexus-motion-stage'+(isPaused?' motion-paused':'')} aria-label="Animated NEXUS security visualization. A three-dimensional shield core is surrounded by animated network connections." role="img">
    <button className="motion-toggle" onClick={()=>setPlaying(v=>!v)} aria-label={isPaused?'Play motion graphics':'Pause motion graphics'} title={isPaused?'Play motion':'Pause motion'}>{isPaused?<Play size={12}/>:<Pause size={12}/>}</button>
    <canvas ref={canvasRef} className="nexus-network-canvas" aria-hidden="true" />
    <div className="stage-grid" aria-hidden="true" />
    <motion.div className="security-orbit orbit-a" animate={isPaused?{}:{rotateX:68,rotateZ:[-18,342]}} transition={{duration:32,repeat:Infinity,ease:'linear'}}><i/><i/><i/></motion.div>
    <motion.div className="security-orbit orbit-b" animate={isPaused?{}:{rotateY:62,rotateX:18,rotateZ:[0,-360]}} transition={{duration:24,repeat:Infinity,ease:'linear'}}><i/><i/></motion.div>
    <motion.div className="security-core" initial={false} animate={isPaused?{}:{y:[0,-9,0],rotateY:[-9,9,-9],rotateX:[5,-4,5]}} transition={{duration:8,repeat:Infinity,ease:'easeInOut'}}>
      <div className="core-backplate"/><div className="core-face"><div className="core-glow"/><ShieldCheck size={48} strokeWidth={1.35}/><span>NEXUS</span></div><div className="core-side"/>
    </motion.div>
    <motion.div className="motion-chip chip-left" animate={isPaused?{}:{y:[0,-5,0]}} transition={{duration:4.2,repeat:Infinity,ease:'easeInOut'}}><Activity size={13}/><span>LIVE SIGNAL</span><b>●</b></motion.div>
    <motion.div className="motion-chip chip-right" animate={isPaused?{}:{y:[0,6,0]}} transition={{duration:5.1,repeat:Infinity,ease:'easeInOut'}}><RadioTower size={13}/><span>NETWORK</span><b>ACTIVE</b></motion.div>
    <div className="stage-caption"><Orbit size={12}/> THREAT SURFACE / 3D TELEMETRY</div>
  </div>
}
