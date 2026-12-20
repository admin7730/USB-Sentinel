import React,{useEffect,useState} from 'react'
import {createRoot} from 'react-dom/client'
import {GlassButton as B,GlassTabs, setGlassTempo} from './components/liquid-glass'
import {GlassMenu as Menu,GlassMenuContent as MenuBody,GlassMenuTrigger as MenuButton,GlassMenuItem as Item} from './components/liquid-glass/glass-menu'
import {GlassDropdownMenu as Drop,GlassDropdownMenuContent as DropBody,GlassDropdownMenuItem as Option,GlassDropdownMenuTrigger as Trigger} from './components/liquid-glass/glass-dropdown-menu'
import {GlassDialog as Dialog,GlassDialogContent as Modal,GlassDialogTitle as Title} from './components/liquid-glass/glass-dialog'
import {GlassInput as Input} from './components/liquid-glass/glass-input'
import {GlassSelect as Select} from './components/liquid-glass/glass-select'
import Switch from './components/liquid-glass/controls/Switch'
import {Activity,Bluetooth,Camera,ChevronRight,ChevronDown,Ellipsis,Download,HeartPulse,House,Info,KeyRound,Keyboard,ListChecks,Mouse,Network,RefreshCw,Search,Settings,ShieldCheck,SlidersHorizontal,Usb,X,HardDrive,LifeBuoy} from 'lucide-react'
setGlassTempo('quick')
const bridge=(window as any).chrome.webview
const emit=(op:string,data={})=>bridge.postMessage({op,...data})
const root=document.documentElement
const cn=['首页','USB 设备','可信设备','身份验证','防护策略','应急恢复','安全事件','系统诊断','设置','关于']
const en=['Overview','USB devices','Trusted devices','Authentication','Policy','Recovery','Events','Diagnostics','Settings','About']
const glyph=[House,Usb,ShieldCheck,KeyRound,SlidersHorizontal,LifeBuoy,ListChecks,HeartPulse,Settings,Info]
const translated={InternalReview:'内置候选',WouldAllow:'预计允许',WouldDeny:'预计拒绝',Protected:'系统保护项',Review:'待确认',Changed:'身份已变化',Restricted:'部分拒绝',Off:'关闭',Present:'已连接',Removed:'已拔出',IdentityChanged:'身份变化',Started:'审计启动',Limited:'未启用拦截',IncompleteRead:'信息不完整',BaselineMissing:'基线设备缺失',BaselineChanged:'基线设备变化',Grant:'已授权',Remove:'已撤销',Authenticated:'身份验证通过',KeyAdded:'已登记密钥'}
function Mark({small=false}){
 const id=small?'sm':'lg'
 return <svg className={small?'mark':'seal'} viewBox="0 0 112 112" fill="none" aria-hidden>
 <defs>
 <linearGradient id={'metal'+id} x1="0" y1="0" x2=".95" y2=".84"><stop stopColor="#fff"/><stop offset=".24" stopColor="#ced0d5"/><stop offset=".52" stopColor="#8b8e95"/><stop offset=".78" stopColor="#e6e7eb"/><stop offset="1" stopColor="#73777c"/></linearGradient>
 <linearGradient id={'black'+id} x1=".1" y1="0" x2=".6" y2="1"><stop stopColor="#505156"/><stop offset=".52" stopColor="#242427"/><stop offset="1" stopColor="#070709"/></linearGradient>
 </defs>
 <path d="M56 5 Q77 15 99 20 L99 52 Q99 85 56 107 Q13 85 13 52 L13 20 Q35 15 56 5Z" fill={'url(#metal'+id+')'} stroke="#eee" strokeWidth="1.3"/>
 <path d="M56 12 Q71 20 92 25 L92 51 Q92 82 56 99 Q20 82 20 51 L20 25 Q41 20 56 12Z" stroke="#0b0b0d" strokeWidth="1.8" fill={'url(#black'+id+')'}/>
 <path d="M56 14 Q72 22 90 26 L90 52 Q90 79 56 97 Q22 79 22 52 L22 26 Q40 22 56 14Z" stroke="#fff" opacity=".27" strokeWidth="1.4"/>
 <g stroke={'url(#metal'+id+')'} strokeWidth="5" strokeLinecap="round" strokeLinejoin="round"><path d="M56 78V32m-7 7 7-8 7 8M38 48v10l18 12 18-12V48"/></g>
 <g fill="#e6e7eb"><circle cx="38" cy="48" r="5"/><rect x="69" y="43" width="10" height="10" rx="1.5"/><circle cx="56" cy="79" r="5"/></g></svg>
}
function App(){
 const [data,setData]=useState<any>(null),[page,setPage]=useState('0'),[dark,setDark]=useState(localStorage.theme!=='light'),[english,setLang]=useState(localStorage.lang==='en')
 const [acrylic,setAcrylic]=useState(localStorage.material==='acrylic'),[menu,setMenu]=useState(false),[filter,setFilter]=useState('all'),[term,setTerm]=useState(''),[q,setQ]=useState('')
 const [modal,show]=useState<any>(null),[busy,pending]=useState(''),[result,notify]=useState(''),[report,setReport]=useState<any>(null)
 const [scope,setScope]=useState('all'),[duration,setDuration]=useState('once'),[note,setNote]=useState(''),[showRoot,setRoot]=useState(localStorage.roots==='true')
 const [fields,setFields]=useState<Record<string,string>>({}),[stamp,time]=useState(''),[limit,setLimit]=useState(100)
 const [method,choose]=useState('key'),[route,via]=useState('hello-password'),[active,setActive]=useState(false)
 useEffect(()=>{setFields({});document.querySelector('main')?.scrollTo(0,0)},[page])
 const l=(z:string,e:string)=>english?e:z
 const label=(a:string)=>english?a:translated[a]||a
 const names=english?en:cn
 const adminButton=<B className="primary" material="tinted" onClick={()=>emit('AdminKeys',{page})}>{l('以管理员身份继续','Continue as administrator')}</B>
 const go=(id:string)=>{setPage(id);show(null);setMenu(false);setFields({});setFilter('all');setTerm('');document.querySelector('main')?.scrollTo(0,0)}
 useEffect(()=>{
   const receive=({data:m})=>{
     if(m.type==='active'){setActive(m.active);pending('');if(m.active)go('4')}
     if(m.type==='view'||m.type==='error'){setData(m);if(m.openKeys)go('3');if(m.openRecovery)go('5');time(new Date().toLocaleTimeString('zh-CN',{hour12:false}))}
     if(m.type==='menu')setMenu(true)
     if(m.type==='done')pending('')
     if(m.type==='readiness')setReport(m.check)
     if(m.type==='result'){
        pending('');setFields({})
        show(null)
        if(m.status==='OK')notify('OK')
        else notify(m.status)
     }
   }
   const preview=(e:any)=>{go(String(e.detail%10));setDark(e.detail<10);setLang(e.detail===10)}
   window.addEventListener('preview',preview);bridge.addEventListener('message',receive);emit('Ready')
   return ()=>{bridge.removeEventListener('message',receive);window.removeEventListener('preview',preview)}
 },[])
 useEffect(()=>{
   root.classList.toggle('dark',dark);root.lang=english?'en':'zh-CN'
   localStorage.theme=dark?'dark':'light';localStorage.lang=english?'en':'zh';localStorage.material=acrylic?'acrylic':'mica';localStorage.roots=String(showRoot)
   emit('Theme',{value:localStorage.theme,extra:localStorage.material})
 },[dark,english,acrylic,showRoot])
 useEffect(()=>{if(result){const id=setTimeout(()=>notify(''),4200);return ()=>clearTimeout(id)}},[result])
 const v=data?.view
 if(!v)return <div className="loading"><Mark small/><h1>{data?l('无法读取审计数据','Audit data unavailable'):l('正在扫描 USB 设备…','Scanning USB devices…')}</h1>
 {data&&<><p>{data.installed?l('请以管理员身份打开，并检查审计服务。','Run as administrator and check the service.'):l('请关闭其他客户端实例并检查数据库。','Close other instances and check the database.')} {data.reason}</p>{data.installed&&!data.admin&&adminButton}<B onClick={()=>emit('Refresh')}>{l('重试','Retry')}</B></>}</div>
 const all=[...v.Findings].sort((a,b)=>Number(b.Denied)-Number(a.Denied)||Number(a.Device.Origin===0)-Number(b.Device.Origin===0))
 const physical=all.filter(x=>x.Device.Origin!==0)
 const offline=v.Catalog.filter(r=>!all.some(f=>r.Device.Fingerprint===f.Device.Fingerprint)).map(r=>({...r,Decision:'Offline'}))
 const mode=[l('审计模式','Audit mode'),l('已关闭','Off'),'On','Lockdown',l('应急恢复','Recovery'),'Degraded'][v.Mode]
 const call=(op:string,value='',extra='',more={})=>{
    if(busy||active)return
    if(!data.admin&&!['Check','Export'].includes(op)){show({admin:true});return}
    pending(op);emit(op,{value,extra,...more})
 }
 const key=()=>{show(null);go('3')}
 const signed=(op:string,value='',extra='',more={})=>v.Enrolled?call(op,value,extra,more):show({key:true})
 const main=(text:string,action:()=>void,icon?:React.ReactNode)=><B material="tinted" className="primary" icon={icon} iconPosition="start" disabled={!!busy} onClick={action}>{text}</B>
 const keyButton=()=>main(v.Enrolled?(v.Keys.length?l('安全密钥','Security key'):'Windows Hello'):l('设置验证方式','Set up access'),key,<KeyRound/>)
 function describe(d:any){
    const types=[d.Root.Class,...d.Children.map(c=>c.Class)]
    const portHub=d.Usb.DeviceClass.startsWith('09')
    if(d.Origin===0)return [Network,l('USB 根集线器','USB root hub')] as const
    if(types.includes('Camera'))return [Camera,d.Children.find(c=>c.Class==='Camera')?.Name||l('摄像头','Camera')] as const
    if(types.includes('Bluetooth'))return [Bluetooth,d.Root.Name] as const
    if(portHub)return [Network,d.Root.Name] as const
    if(types.includes('DiskDrive'))return [HardDrive,d.Root.Name] as const
    if(types.includes('Mouse')&&types.includes('Keyboard'))return [Mouse,l('复合输入设备','Composite input device')] as const
    if(types.includes('Keyboard'))return [Keyboard,d.Root.Name] as const
    return [Usb,d.Root.Name] as const
 }
 function row(f:any){
    const d=f.Device,id=d.Fingerprint,[Icon,title]=describe(d)
    const eligible=data.eligible.includes(id),trusted=v.Grants.some(g=>g.Snapshot.Fingerprint===id)
    const place=d.Port.match(/USB\(\d+\)/g)?.map(s=>s.match(/\d+/)[0]).join(' › ')
    return <div key={id} className="device">
     <span className="tile"><Icon size={20}/></span>
     <div className="growText"><strong title={d.Root.Name}>{title}</strong><small>{d.VidPid.replace('VID_','').replace('&PID_',':')||'ROOT'}　{d.Usb.Version?'USB '+d.Usb.Version:''}</small></div>
     <span className="port">{place?l('端口 ','Port ')+place:'—'}</span>
     <span className={'decision '+(f.Denied?'caution':trusted?'safe':'')}>{f.Decision==='Offline'?l('离线','Offline'):label(f.Decision)}</span>
     <div className="buttons">{eligible&&!trusted&&<B material="tinted" className="register" size="sm" onClick={()=>{setScope('all');setDuration('once');setNote('');show({grant:d})}}>{l('登记','Trust')}</B>}
     <B size="sm" aria-label={l('查看详情','Details')+' '+title} className="circle" icon={<ChevronRight/>} onClick={()=>show({device:d})}/></div>
    </div>
 }
 const shown=(page==='0'&&!showRoot?physical:filter==='offline'?offline:filter==='catalog'?[...all,...offline]:all).filter(f=>(filter==='catalog'||showRoot||f.Device.Origin!==0||filter==='root')&&
   (page==='0'||filter==='all'||filter==='catalog'||filter==='offline'||(filter==='root'?f.Device.Origin===0:filter==='denied'?f.Denied:f.Device.Origin===1))&&
   (page==='0'||[...describe(f.Device).slice(1),f.Device.Root.Name,f.Device.VidPid,f.Device.Usb.Serial,f.Device.Port].join(' ').toLowerCase().includes(term.toLowerCase())))
 const tabs=(items:string[][],val:string,change:(s:string)=>void)=><GlassTabs aria-label={l('筛选','Filter')} options={items.map(([value,label])=>({value,label}))} value={val} onValueChange={change}/>
 const records=v.Events.map((e,i)=>({...e,i})).filter(e=>[e.Time,e.Kind,label(e.Kind),e.Detail,e.Level,e.Target,new Date(e.Time).toLocaleString()].join(' ').toLowerCase().includes(q.toLowerCase()))
 const field=(name:string,title:string,secret=false)=><label className="field">{title}<Input disabled={!data.admin} type={secret?'password':'text'} value={fields[name]||''} maxLength={256} autoComplete="off" onValueChange={value=>setFields(prev=>({...prev,[name]:value}))}/></label>
 const toggle=(txt:string,checked:boolean,change:(b:boolean)=>void)=><div className="setting"><Switch theme={dark?'dark':'light'} label={txt} checked={checked} onChange={change} color="#30d158" labelSide="left"/></div>
 const history=page==='6'&&<div className="sheet">{records.slice(0,limit).map(e=><div key={e.i} className="event"><small>{new Date(e.Time).toLocaleString()}</small><span className={e.Level==='Warning'?'caution':''}>{label(e.Kind)}</span><div>{e.Target}<small>{e.Detail}</small></div></div>)}
 {!records.length&&<p>{l('没有匹配的记录','No matching events')}</p>}{records.length>limit&&<B onClick={()=>setLimit(limit+100)}>{l('加载更多','Load more')}</B>}</div>
 const previewSet=physical.slice(0,3)
 const roots=all.filter(f=>f.Device.Origin===0)
 const groups=Array.from(new Set(previewSet.map(f=>f.Device.Root.Parent)))
 const msg:any={UnauthorizedAccessException:l('验证未通过，请检查凭据及设备','Verification failed'),OK:l('已完成','Done'),Saved:l('已保存','Saved'),Cancelled:l('验证未完成','Verification cancelled'),OperationCanceledException:l('已取消','Cancelled'),TimeoutException:l('请求超时或尝试过多，请稍后重试','Please try again later'),ArgumentException:l('请填写三个不同的问题和答案，问题至少三个字、答案至少两个字','Provide three different questions and answers')}
 const nums=[1,2,3],answers=nums.map(i=>fields['a'+i]||''),questions=nums.map(i=>fields['q'+i]||'')
 const recoveryRoute=v.Keys.length?route:'password-answers'
 return <div className="shell" data-loaded={page}>
 <aside><div className="brand"><Mark small/><div>USB Sentinel<small>{l('设备与访问','Devices & Access')}</small></div></div>
 <GlassTabs key={String(dark)} className="rail" orientation="vertical" size="lg" aria-label={l('主菜单','Navigation')} value={page} onValueChange={go} highlightClassName="activeTab"
 options={names.map((label,i)=>{const Icon=glyph[i];return {value:String(i),label,icon:<span className={"navIcon icon"+i}><Icon/></span>}})}/>
 <div className="connection"><span className="dot"/>{active?l('限时实验中','Test in progress'):l('本地档案','Local profile')}<small>{l('上次扫描','Last scan')}　{stamp}</small></div></aside>
 <main data-glass-skip={modal?"":undefined}><header><h1>{page==='0'?l('设备概览','Device overview'):names[Number(page)]}</h1>
 <div className="actions"><B icon={<RefreshCw/>} className="circle large" aria-label={l('重新扫描','Rescan')} onClick={()=>emit('Refresh')}/>
 {active?<B onClick={()=>emit('Stop')}>{l('结束测试','End test')}</B>:page!=='3'&&keyButton()}
 <Menu open={menu} onOpenChange={setMenu}><MenuButton aria-label={l('更多操作','More actions')} className="more"><Ellipsis/></MenuButton>
 <MenuBody align="end"><Item onSelect={()=>setDark(!dark)}>{dark?l('浅色模式','Light mode'):l('深色模式','Dark mode')}</Item><Item onSelect={()=>setLang(!english)}>{l('English','简体中文')}</Item>
 <Item onSelect={()=>go('8')}>{names[8]}</Item><Item onSelect={()=>emit('Exit')}>{l('退出客户端','Exit client')}</Item></MenuBody></Menu></div></header>
 {page==='0'&&<section className="banner">
 <Mark/><div className="heroText"><h2>{l('已连接 ','')}{physical.length}{l(' 台 USB 设备',' USB devices connected')}</h2>
 <p>{l('已信任','Trusted')} {v.Grants.length}　 ·　{l('预计拒绝','Would deny')} {physical.filter(x=>x.Denied).length}　 ·　{active?l('正在验证设备安装限制','Testing installation limits'):l('仅记录，不拦截','Logging only, no blocking')}</p></div>
 <div className="mode"><Activity size={16}/>{active?l('实验中','Testing'):mode}</div></section>}
 {(page==='0'||page==='1')&&<>
 {page==='0'?<div className="sectiontitle"><h3>{l('当前设备','Connected')}</h3><B size="sm" icon={<ChevronRight/>} onClick={()=>{go('1');setFilter('catalog')}}>{l('全部档案','All records')} · {v.Catalog.length}</B></div>:
 <><div className="toolbar"><Input start={<Search/>} placeholder={l('搜索名称、VID 或序列号','Name, VID or serial')} value={term} onValueChange={setTerm}/>
 <Select label={l('设备范围','Show')} className="filter" options={['all','denied','internal','root','offline','catalog'].map((value,i)=>({value,label:(english?['Connected','Would deny','Internal','Root hubs','Offline','All records']:['当前连接','预计拒绝','内置候选','根集线器','离线档案','全部档案'])[i]}))} value={filter} onValueChange={x=>setFilter(x||'all')}/></div>
 <p>{l('打开即扫描。新设备自动建档，加入可信列表需要你确认。','Scanning is automatic. Trust needs your confirmation.')}</p></>}
 <section className="sheet devices" data-glass-skip="">{shown.map(row)}{!shown.length&&<p>{l('此范围内没有设备','No devices in this view')}</p>}</section></>}
 {page==='2'&&<section className="sheet"><h3>{l('已授权设备','Authorized devices')} · {v.Grants.length}</h3>
 <p>{l('从当前连接列表选择外设，确认接口和期限后验证身份。','Choose a connected device, scope and duration, then verify your identity.')}</p><B onClick={()=>go('1')}>{l('选择已连接设备','Choose a device')}</B>
 {v.Grants.map(g=><div className="setting" key={g.Snapshot.Fingerprint}><div>{g.Snapshot.Root.Name} · {g.Scope}<small>{g.Note}　{g.Once?l('单次','Once'):g.Until?new Date(g.Until).toLocaleString():l('永久','Always')}</small></div><B onClick={()=>signed('Remove',g.Snapshot.Fingerprint)}>{l('撤销','Revoke')}</B></div>)}</section>}
 {page==='3'&&<>
 <section className="sheet"><div className="identity"><span className="emblem"><KeyRound size={28}/></span><div><h2>{v.Enrolled?(v.Keys.length?l('USB 安全密钥','USB security key'):'Windows Hello'):l('选择验证方式','Choose sign-in method')}</h2><small>{v.Enrolled?l('重新设置会替换当前凭据与恢复密码。','Changing settings replaces your credentials and recovery code.'):l('用于管理可信设备和防护策略。','Protect changes to trusted devices and policies.')}</small></div></div>
 <div className="methods">{tabs([['key',l('安全密钥','Security key')],['hello','Windows Hello · PIN']],method,choose)}</div>
 <p>{method==='key'?l('先绑定 Windows Hello 以便找回，再插入 FIDO2 安全密钥完成验证。','Set up Windows Hello for recovery, then verify your FIDO2 key.'):l('通过 Windows 系统窗口验证。可用 PIN，也可能显示人脸或指纹。','Use your Windows PIN, face or fingerprint in the system prompt.')}</p></section>
 <section className="sheet"><h3>{l('设置三个密保问题','Set three security questions')}</h3>
 <small>{l('问题会显示在找回页。请使用不同且难猜的答案，不要填写 PIN。','Questions appear during recovery. Use distinct private answers, never your PIN.')}</small>
 {nums.map(i=><div className="pair" key={i}>{field('q'+i,l('问题 ','Question ')+i)}{field('a'+i,l('答案 ','Answer ')+i,true)}</div>)}
 <div className="footerAction"><small>{!data.admin?l('先以管理员身份继续，再填写问题和答案。','Elevate first, then enter your questions.'):l('完成后将显示可打印的恢复密码。','A printable recovery password will appear after setup.')}</small>
 {data.admin?main(l('验证并绑定','Verify and bind'),()=>call('Enroll',method,'',{questions,answers})):adminButton}</div></section></>}
 {page==='4'&&<><section className="sheet"><h3>{l('设备审计','Device audit')}</h3>{toggle(l('记录并评估设备','Evaluate devices'),v.Mode===0,b=>signed(b?'Audit':'Off'))}
 <p>{l('接入时自动核对设备身份和接口，审计模式不会阻止接入。','Audit checks identity and interfaces without blocking access.')}</p></section>
 <section className="sheet"><div className="identity"><span className="emblem"><ShieldCheck size={26}/></span><div><h2>{l('限制陌生 USB 安装','Restrict new USB installations')}</h2><small>{l('隔离机专用 · 最长约 5 分钟','Isolated lab only · approximately 5 minutes')}</small></div></div>
 <p>{l('在所有端口限制新设备安装。请先拔出未知外设。已安装过的设备仍可能运行，黑色提示层不能证明设备被隔离。','Applies to all ports. Remove unknown devices first. Previously installed devices may still work. An alert is not proof of isolation.')}</p>
 {active?<B onClick={()=>emit('Stop')}>{l('结束并撤回策略','End and restore')}</B>:main(l('验证并开始隔离机测试','Verify and test in lab'),()=>signed('Protect'))}</section></>}
 {page==='5'&&<section className="sheet"><div className="identity"><span className="emblem"><LifeBuoy size={26}/></span><h2>{l('找回访问权限','Restore access')}</h2></div>
 {!v.Enrolled?<><p>{l('先绑定验证方式并保存恢复密码。','Set up a sign-in method and keep your recovery password.')}</p>{keyButton()}</>:<>
 {v.Keys.length>0?<div className="methods">{tabs([['hello-password',l('Hello 与恢复密码','Hello + password')],['hello-answers',l('Hello 与密保问题','Hello + questions')]],route,x=>{via(x);setFields({})})}</div>:null}
 <p>{v.Keys.length?l('完成 Windows Hello 验证后绑定新密钥。旧密钥和旧恢复密码将失效。','Verify with Hello and bind a replacement key. The old key and recovery password will expire.'):l('输入恢复密码，回答全部三个问题，然后重新绑定 Windows Hello。','Enter the recovery password and answer all three questions to rebind Hello.')}</p>
 {recoveryRoute!=='hello-answers'&&field('pw',l('恢复密码','Recovery password'),true)}
 {recoveryRoute!=='hello-password'&&nums.map(i=><div key={i}>{field('a'+i,v.Questions[i-1],true)}</div>)}
 {data.admin?main(l('验证并重新绑定','Verify and rebind'),()=>call('Recover',recoveryRoute,fields.pw||'',{answers})):adminButton}</>}</section>}










 {page==='6'&&<><div className="toolbar"><Input start={<Search/>} placeholder={l('筛选时间、设备、级别或事件','Filter events')} value={q} onValueChange={setQ}/><Drop><Trigger><Download size={16}/>{l('导出','Export')}<ChevronDown size={15}/></Trigger>
 <DropBody align="end">{['CSV','JSON','TXT'].map(format=><Option key={format} onSelect={()=>call('Export',format,'',{indices:records.map(r=>r.i)})}>{format}</Option>)}</DropBody></Drop></div>{history}</>}
 {page==='7'&&<section className="sheet"><h3>{l('系统环境','System')}</h3><p>Microsoft Defender　{data.defender}<br/>{l('首次基线','Baseline')}　{v.Baseline}<br/>{l('后台服务','Service')}　{data.installed?l('已连接','Connected'):l('未安装','Not installed')}<br/>{l('Windows 原生设备策略 · 无自定义驱动','Windows device policies · no custom driver')}</p>
 <B onClick={()=>call('Check')}>{l('只读检查扫描条件','Check scan readiness')}</B>
 {report&&<p>{report.Blockers.join(' · ')}<br/>{report.Result} {report.Evidence.map(e=>e.Id).join(' / ')}</p>}</section>}
 {page==='8'&&<div className="preferences">
 <section className="settingsPreview" aria-label={l('USB 列表预览','USB list preview')}>
 <div className="previewTop"><strong>{l('USB 列表预览','USB list preview')}</strong>
 <B size="sm" icon={<ChevronRight/>} onClick={()=>{setFilter('all');setTerm('');go('1')}}>{l('查看全部','View all')} · {physical.length}</B></div>
 {groups.map((parent:string)=>{
   const hub=roots.find(x=>x.Device.Root.Id===parent)
   const showParent=showRoot&&!!hub
   return <div className={'previewGroup'+(showParent?' branched':'')} key={parent}>
   {showParent&&<div className="previewHub"><Network/>{hub.Device.Root.Name}</div>}
   {previewSet.filter(x=>x.Device.Root.Parent===parent).map(({Device:d})=>{
     const [Icon,title]=describe(d)
     const n=d.Port.match(/USB\((\d+)\)$/)?.[1]
     return <div className="previewLine" key={d.Fingerprint}>
      <span className="miniDevice"><Icon/></span><span className="miniName">{title}</span>
      <small>{n?l('端口 ','Port ')+n:d.VidPid}</small></div>
   })}</div>})}
 {!physical.length&&<p>{l('当前没有可预览的 USB 设备','No USB devices connected')}</p>}
 </section>
 <h3>{l('外观与设备','Appearance & devices')}</h3>
 <section className="sheet">
 <div className="setting"><Switch theme={dark?'dark':'light'} label={l('深色模式','Dark mode')} checked={dark} onChange={setDark} color="#30d158" labelSide="left"/></div>
 <div className="setting"><Switch theme={dark?'dark':'light'} label={l('显示 USB 根集线器','Show USB root hubs')} description={l('查看设备与控制器的连接关系','See which controller a device connects to')} checked={showRoot} onChange={setRoot} color="#30d158" labelSide="left"/></div></section>
 <h3>{l('语言与窗口','Language & window')}</h3>
 <section className="sheet">
 <div className="setting"><div>{l('界面语言','Language')}</div>{tabs([['cn','简体中文'],['en','English']],english?'en':'cn',x=>setLang(x==='en'))}</div>
 <div className="setting"><div>{l('窗口材质','Window material')}<small>{acrylic?l('亚克力，透出窗口背后的颜色','Acrylic picks up colors behind the window'):l('云母，随桌面底色变化','Mica follows your desktop colors')}</small></div>{tabs([['mica','Mica'],['acrylic','Acrylic']],acrylic?'acrylic':'mica',x=>setAcrylic(x==='acrylic'))}</div>
 </section></div>}


 {page==='9'&&<section className="sheet"><Mark small/><h2>USB Sentinel · 0.3</h2><p>{l('默认审计。原生安装限制仅供隔离机验证，无法保证阻止所有 BadUSB。','Windows USB audit preview. Native installation restrictions for isolated labs. No BadUSB prevention.')}</p><p>Liquid Glass UI · © 2026 Bilal Abdullah Gürşen · MIT<br/>React 19 · WebView2 · .NET 10</p></section>}
 </main>
 <Dialog open={!!modal} onOpenChange={open=>{if(!open)show(null)}}><Modal className="details" tint={.95} dim={.62} blur={24}>
 <div className="sheetTitle"><Title>{modal?.device?l('设备档案','Device record'):modal?.grant?l('登记可信设备','Trust device'):modal?.key?l('先设置验证方式','Set up authentication'):l('需要管理员权限','Administrator required')}</Title>
 <B size="sm" icon={<X/>} aria-label={l('关闭','Close')} className="circle" onClick={()=>show(null)}/></div>
 {modal?.device&&<><p>{modal.device.Root.Name}</p><pre>{JSON.stringify(v.Catalog.find(r=>r.Device.Fingerprint===modal.device.Fingerprint)||modal.device,null,2)}</pre></>}
 {modal?.admin&&<><p>{l('管理安全密钥需要 Windows 管理员权限。继续后会重新打开客户端，不安装服务。','Management requires Windows administrator access. The app will reopen without installing a service.')}</p>{adminButton}</>}
 {modal?.key&&<>{keyButton()}</>}

 {modal?.grant&&<><p>{modal.grant.Root.Name}　{modal.grant.VidPid}<br/>{modal.grant.Port}</p>
 <Select className="wide" label={l('允许的接口','Interfaces')} value={scope} options={[{value:'all',label:l('当前全部接口','Current interfaces')},...(modal.grant.Usb.Interfaces.some(i=>i.includes(' 08'))?[{value:'storage',label:l('仅存储','Storage only')}]:[]),...modal.grant.Usb.Interfaces.map(value=>({value,label:value}))]} onValueChange={x=>x&&setScope(x)}/>
 <Select className="wide" label={l('授权有效期','Duration')} value={duration} options={['always','once','hour'].map((value,i)=>({value,label:(english?['Always','This connection','One hour']:['永久','仅本次连接','1 小时'])[i]}))} onValueChange={x=>x&&setDuration(x)}/>
 <Input placeholder={l('备注（选填）','Optional note')} value={note} onValueChange={setNote} maxLength={128}/><p>{l('绑定当前端口。设备身份可能被仿冒，请确认来源。','Port bound. Identifiers can be spoofed.')}</p>
 {main(l('确认并验证','Confirm and verify'),()=>signed('Grant',modal.grant.Fingerprint,scope+'|'+duration,{note}))}</>}
 </Modal></Dialog>
 {(busy||result)&&<div role="status" className="notice">{busy?l('正在处理…','Working…'):msg[result]||result}</div>}
 </div>
}
createRoot(document.getElementById('root')!).render(<App/>)

