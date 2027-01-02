"use strict";
const by=id=>document.getElementById(id);
const root=document.documentElement;
const viewKey="sentinel-view-v1";
let settings={};
try{settings=JSON.parse(localStorage.getItem(viewKey)||"{}")}catch{}
if(!settings||typeof settings!=="object"||Array.isArray(settings))settings={};
let graphModel=null,labels={},current=[],pending=null,paused=false,snapshot=false,fetching=false;
let filtered=[],sortKey="ts",direction=-1,lastFocus=null,announceTimer,printAll=false,epoch=0;
const panels=["overview","graph","intel","inspector","eval","gov"];
const columns={tool_name:"Tool",server_id:"Server",ts:"Time (UTC)",decision:"Decision",rule_id:"Rule",gateway_latency_ms:"Latency",trace_id:"Trace"};
const historyStack=[];
const count=n=>Number(n).toLocaleString();
function remember(){try{localStorage.setItem(viewKey,JSON.stringify(settings))}catch{announce("Browser preferences unavailable")}}
function announce(text){clearTimeout(announceTimer);announceTimer=setTimeout(()=>by("statusText").textContent=text,300)}
function timeLabel(date){return new Date(date).toISOString()}
function create(tag,text,parent){
 const el=document.createElement(tag);el.textContent=text;
 if(parent)parent.append(el);return el
}

function setupPolicyCheck(){
 const editor=by("policyCases"),file=by("policyFile"),run=by("policyRun"),status=by("policyStatus");
 const rows=by("policyRows"),failed=by("policyFailures"),results=by("policyResults");
 const limit=1024*1024;
 const example=[
   {id:"read-notes",server_id:"docs",tool_name:"read_document",arguments:{path:"notes.md"},
    observed_hash:"bc98c392b0fe26929da89ce38ed3d1726cedb58dad7667c166ddcc523189e58f",expect:"ALLOW"},
   {id:"write-notes",server_id:"docs",tool_name:"write_document",arguments:{path:"notes.md"},
    expect:"DENY",rule_id:"emergency_read_only"}
 ];
 const errors={
   400:"Check each case against the case format. Use distinct IDs and valid inputs.",
   401:"Sign in to the dashboard before checking the policy.",
   403:"Access denied. Check your sign-in and use the local dashboard address.",
   404:"Policy checks are disabled. Start sentinel ui with --token-file and --policy-file.",
   413:"The case file exceeds the 1 MiB limit.",
   415:"The dashboard requires a JSON request.",
   503:"The policy is unavailable. Check the configured file and its validity."
 };
 let original=null,revision=0,request=null;
 function notify(text,kind=""){
   status.textContent=text;
   status.dataset.state=kind;
 }
 function busy(active){
   run.disabled=file.disabled=by("policySample").disabled=active;
   editor.readOnly=active;
   results.setAttribute("aria-busy",String(active));
 }
 function reset(){
   revision++;
   request?.abort();
   request=null;
   busy(false);
   original=null;
   results.hidden=true;
   failed.checked=false;
   for(const id of ["policyRows","policyMissing","policyLint","policyCoverage","policyMissingTitle","policyLintTitle"]){
     by(id).replaceChildren();
   }
   file.value="";
   notify("");
 }
 editor.oninput=reset;
 by("policyClear").onclick=()=>{
   reset();
   editor.value="";
   editor.focus();
 };
 by("policySample").onclick=()=>{
   reset();
   editor.value=JSON.stringify(example,null,2);
   notify("Two fictional cases loaded. Your local policy may produce different decisions.");
 };
 file.onchange=async()=>{
   const selected=file.files[0];
   if(!selected)return;
   reset();
   editor.value="";
   if(selected.size>limit)return notify(errors[413],"error");
   const ticket=revision;
   busy(true);
   try{
     const bytes=await selected.arrayBuffer();
     if(ticket!==revision)return;
     // Keep the original line endings even though textarea normalizes them.
     original=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes);
     editor.value=original;
     notify("File loaded. Review the cases before running checks.");
   }catch{
     if(ticket===revision)notify("Unable to read the file. Choose a UTF-8 JSON file.","error");
   }finally{
     if(ticket===revision)busy(false);
   }
 };
 failed.onchange=()=>{
   for(const row of rows.rows)row.hidden=failed.checked&&row.dataset.outcome==="pass";
   by("policyTable").scrollTop=0;
 };
 function show(data,total){
   const {ok,coverage,lint,results:items}=data;
   if(typeof ok!=="boolean"||!Array.isArray(items)||items.length!==total||
      !Array.isArray(lint)||!Array.isArray(coverage?.missing)||
      !Number.isInteger(coverage.configured)||!Number.isInteger(coverage.covered)||
      !(coverage.percent===null||Number.isFinite(coverage.percent)))throw Error();
   const fragment=document.createDocumentFragment();
   let passed=0;
   for(const item of items){
     if(typeof item.ok!=="boolean"||![item.id,item.expected,item.actual,item.rule_id].every(x=>typeof x==="string"))throw Error();
     const row=create("tr","",fragment);
     row.dataset.outcome=item.ok?"pass":"fail";
     const name=create("th",item.id,row);
     name.scope="row";
     const expected=create("td",item.expected,row);
     if(item.expected_rule_id)create("code",item.expected_rule_id,expected);
     create("td",item.actual,row);
     create("code",item.rule_id,create("td","",row));
     create("td",item.ok?"Pass":"Fail",row);
     if(item.ok)passed++;
   }
   rows.replaceChildren(fragment);
   failed.disabled=passed===total;
   const percent=coverage.percent===null?"":" ("+coverage.percent+"%)";
   by("policyCoverage").textContent=coverage.configured?
     count(coverage.covered)+" of "+count(coverage.configured)+" tool entries covered"+percent:
     "No configured tool entries to measure";
   by("policyMissingTitle").textContent="Uncovered entries · "+count(coverage.missing.length);
   for(const tool of coverage.missing)create("li",tool,by("policyMissing"));
   by("policyLintTitle").textContent="Policy findings · "+count(lint.length);
   for(const finding of lint){
     const li=create("li","",by("policyLint"));
     create("code",finding.code,li);
     li.append(" ",[finding.tool,finding.message].filter(Boolean).join(" — "));
   }
   results.hidden=false;
   by("policyTable").scrollTop=0;
   notify((ok?"Checks passed. ":"Review needed. ")+passed+" of "+total+" cases passed. "+lint.length+" policy findings.",ok?"pass":"error");
 }
 run.onclick=async()=>{
   const raw=original??editor.value;
   reset();
   original=raw;
   if(new TextEncoder().encode(raw).length>limit)return notify(errors[413],"error");
   let cases;
   try{cases=JSON.parse(raw.replace(/^\uFEFF/,""))}catch{return notify("Enter valid JSON or load the example.","error")}
   if(!Array.isArray(cases)||!cases.length||cases.length>500)return notify("Use a JSON array of 1–500 cases.","error");
   const ticket=revision,controller=new AbortController();
   request=controller;
   const timer=setTimeout(()=>controller.abort(),30000);
   busy(true);
   notify("Checking "+cases.length+" cases…");
   try{
     const response=await fetch("/api/policy/check",{
       method:"POST",mode:"same-origin",credentials:"same-origin",redirect:"error",cache:"no-store",
       headers:{"Content-Type":"application/json"},body:raw,signal:controller.signal
     });
     if(ticket!==revision)return;
     if(!response.ok)return notify(errors[response.status]||"Policy check failed. Check the local dashboard.","error");
     const data=await response.json();
     if(ticket===revision)show(data,cases.length);
   }catch{
     if(ticket===revision)notify(controller.signal.aborted?"Policy check timed out.":"Could not verify results. Check the local dashboard and retry.","error");
   }finally{
     clearTimeout(timer);
     if(ticket===revision){request=null;busy(false)}
   }
 };
}
setupPolicyCheck();
const workspace=by("workspace");
workspace.innerHTML=[
 '<div class="toolbar"><span id="source">Live workspace</span><button id="palette">Find a view</button><button id="tourStart">Take a tour</button><button id="help">Shortcuts</button><button id="pause">Pause updates</button><button id="print">Print</button></div>',
 '<aside id="tour" hidden><strong id="tourTitle" tabindex="-1"></strong><p id="tourDetail"></p><button id="tourBack">Back</button> <button id="tourNext">Next</button> <button id="tourClose">Exit tour</button></aside>',
 '<details id="settingsPanel"><summary id="settings">View options</summary><div class="options">',
 '<label>Density<select id="density"><option value="normal">Comfortable</option><option value="dense">Compact</option></select></label>',
 '<label>Line height<input id="spacing" type="range" min="1.3" max="2" step=".1"></label>',
 '<label>Workspace width<input id="width" type="range" min="850" max="1800" step="50"></label>',
 '<label>Start view<select id="startView"></select></label>',
 '<label>Label preview<select id="language"><option value="standard">Default</option><option value="pseudo">Expanded</option><option value="rtl">Right to left</option></select></label>',
 '<button id="auditView">Check accessibility</button><button id="reset">Reset view</button></div><p id="checks"></p></details>',
 '<p id="statusText" role="status"></p><p id="issues" role="alert"></p>',
 '<dialog id="commands" aria-labelledby="commandTitle"><h2 id="commandTitle">Find a view</h2><input id="query" aria-label="Search views" placeholder="Search views"><div id="choices"></div><p id="keys"></p><button id="close">Close</button></dialog>'
].join("");
const tourSteps = [
 ["overview","Start with audit integrity. A broken chain needs investigation before you rely on the decision counts."],
 ["intel","Review the detected server commands and compare their tool manifests with your approved pins."],
 ["inspector","Filter by tool or decision, then select an event to review its rule and trace. A snapshot pauses the live event feed."],
 ["graph","Explore the example risk graph. Use the arrow keys on a node to follow its connections. This example is separate from your local inventory."],
 ["eval","Compare missed attacks and false alarms on the bundled examples. Results apply only to the evaluated cases."],
 ["gov","Check outstanding approval requests and review the evidence summary before sharing findings."]
];
let tourIndex=0, previousView;
function showStep(index){
 const [key,description]=tourSteps[index];
 const tab=[...tabs].find(t=>t.dataset.tab===key);
 tourIndex=index;
 tab.click();
 by("tour").hidden=false;
 by("tourTitle").textContent=(index+1)+" of "+tourSteps.length+" · "+tab.textContent;
 by("tourDetail").textContent=description;
 by("tourBack").disabled=index===0;
 by("tourNext").textContent=index===tourSteps.length-1?"Finish":"Next";
 by("tourTitle").focus()
}
function exitTour(){
 by("tour").hidden=true;
 previousView?.click();
 by("tourStart").focus()
}
by("tourStart").onclick=()=>{
 if(by("tour").hidden)previousView=document.querySelector("nav button.active");
 showStep(0)
};
by("tourBack").onclick=()=>showStep(tourIndex-1);
by("tourNext").onclick=()=>tourIndex===tourSteps.length-1?exitTour():showStep(tourIndex+1);
by("tourClose").onclick=exitTour;
for(const tab of tabs)tab.addEventListener("click",()=>{by("tour").hidden=true});

let auditBroken=false;
const unavailable=new Set();
function showHealth(){
 const warnings=[];
 if(auditBroken)warnings.push("Audit chain verification failed. Preserve the database and investigate before relying on these events.");
 if(unavailable.size){
   const names=[...tabs].filter(t=>unavailable.has(t.dataset.tab)).map(t=>t.textContent);
   warnings.push("Unavailable views · "+names.join(", ")+". Displayed data may be stale. Refresh to retry.")
 }
 const el=by("serviceWarning"),message=warnings.join(" ");
 if(el.textContent!==message)el.textContent=message;
 el.hidden=!message
}
const inspector=by("events-table");
inspector.innerHTML=[
 '<div class="filters"><label>From (local)<input id="timeFrom" type="datetime-local"></label><label>Until (local)<input id="timeTo" type="datetime-local"></label>',
 '<label>Tool or server<input maxlength="128" id="searchTool" type="search"></label><button id="applyFilter">Apply</button><button id="undoFilter" disabled>Previous filter</button></div>',
 '<details id="queries"><summary>Advanced search and saved views</summary>',
 '<p>Match part of a field, ignoring case. Use spaces for AND, | for OR and - to exclude. Fields are tool, server, rule, decision and trace. Combine up to 12 terms.</p>',
 '<div class="filters"><label>Expression<input id="expression" maxlength="256" placeholder="tool:write -server:test | decision:deny"></label><button id="runQuery">Apply search</button><button id="clearQuery">Clear filters</button></div>',
 '<p>Save or link the applied filters only. Names and search terms may be sensitive. Saved views stay in this browser. Links use the local dashboard address and do not include events or credentials.</p>',
 '<div class="filters"><label>View name<input id="viewName" maxlength="48"></label><button id="saveView">Save view</button><label>Saved views<select id="viewList"></select></label><button id="loadView">Load</button><button id="deleteView">Remove</button><button id="linkView">Create link</button></div>',
 '<label id="viewOutput" hidden>Filter link<input readonly id="viewUrl"></label><p id="viewMessage" role="status"></p></details>',
 '<details><summary>Columns and files</summary><div id="columns" class="options"></div><div class="options"><label>Open local snapshot<input id="file" type="file" accept=".json"></label><button id="exportEvents">Save snapshot</button><button id="saveHtml">Save offline report</button><button id="live">Return to live</button></div>',
 '<p>Snapshot files contain visible event metadata and trace identifiers. They exclude arguments and response bodies.</p></details>',
 '<p class="sub" id="summary"></p><div id="events-scroll" tabindex="0" role="region" aria-label="Event list"><table aria-label="Filtered events"><thead><tr id="event-head"></tr></thead><tbody id="rows"></tbody></table></div>',
 '<details id="comparison"><summary id="compare">Compare sessions</summary><div class="compare-grid"><div><select id="left" aria-label="First trace"></select><ol id="leftList"></ol></div><div><select id="right" aria-label="Second trace"></select><ol id="rightList"></ol></div></div></details>',
 '<details><summary>How to read decisions</summary><p>ALLOW passed the recorded checks. DENY stopped the request. REQUIRE_HITL needs human review. Dates are shown in UTC. Filtering applies to the loaded events and the overview count.</p></details>'
].join("");
for(const tab of tabs)by("startView").add(new Option(tab.textContent,tab.dataset.tab));
for(const [key,label] of Object.entries(columns)){
 const el=create("label","",by("columns")),box=create("input","",el);
 box.type="checkbox";box.value=key;box.disabled=key==="tool_name";
 el.append(label);
 box.onchange=()=>{settings.hidden=[...by("columns").querySelectorAll("input:not(:checked)")].map(x=>x.value);remember();drawHeader();drawRows()}
}
function prefs(){
 root.dataset.theme=["dark","light","contrast"].includes(settings.theme)?settings.theme:"dark";
 by("themeBtn").value=root.dataset.theme;
 document.body.classList.toggle("dense",settings.density==="dense");
 by("density").value=settings.density||"normal";
 by("startView").value=settings.startView||"overview";
 by("language").value=settings.language||"standard";
 by("width").value=settings.width||1300;
 by("spacing").value=settings.spacing||1.5;
 by("main").style.maxWidth=by("width").value+"px";
 root.style.setProperty("--space",by("spacing").value);
 root.dir=settings.language==="rtl"?"rtl":"ltr";
 for(const el of by("columns").querySelectorAll("input"))el.checked=!(settings.hidden||[]).includes(el.value);
 for(const [key,text] of Object.entries(labels)){
   const el=by(key)||[...tabs].find(b=>b.dataset.tab===key);
   if(el)el.textContent=settings.language==="pseudo"?"["+text+" ··· "+text.slice(0,4)+"]":text
 }
 drawHeader();drawRows();
}
for(const key of ["density","spacing","width","language","startView"])by(key).onchange=()=>{
 settings[key]=by(key).value;remember();prefs()
};
by("themeBtn").onchange=()=>{settings.theme=root.dataset.theme=by("themeBtn").value;remember()};
const emptyFilter=()=>({from:"",to:"",tool:"",expr:""});
const fields={tool:"tool_name",server:"server_id",rule:"rule_id",decision:"decision",trace:"trace_id"};
function compileQuery(expr){
 if(!expr.trim())return ()=>true;
 let terms=0;
 const groups=expr.toLowerCase().split("|").map(group=>group.trim().split(/\s+/).map(term=>{
   const parts=/^(-?)(tool|server|rule|decision|trace):(.+)$/.exec(term);
   if(!parts||++terms>12)throw Error("Invalid expression");
   const [,negative,field,text]=parts;
   return row=>String(row[fields[field]]??"").toLowerCase().includes(text)!==Boolean(negative)
 }));
 return row=>groups.some(group=>group.every(test=>test(row)))
}
function validFilter(v){
 if(!v||Object.keys(emptyFilter()).some(k=>typeof v[k]!=="string"||/[\x00-\x1f]/.test(v[k])))return false;
 if(v.tool.length>128||v.expr.length>256)return false;
 for(const date of [v.from,v.to]){
   if(!date)continue;
   const input=document.createElement("input");input.type="datetime-local";input.value=date;
   if(input.value!==date||!Number.isFinite(Date.parse(date)))return false
 }
 try{compileQuery(v.expr)}catch{return false}
 return !v.from||!v.to||Date.parse(v.from)<Date.parse(v.to)
}
const message=text=>by("viewMessage").textContent=text;
function listViews(){
 const list=by("viewList");list.replaceChildren();
 for(const [i,item] of settings.views.entries())list.add(new Option(item.name,i));
 list.disabled=by("loadView").disabled=by("deleteView").disabled=!settings.views.length
}
settings.views=Array.isArray(settings.views)?settings.views.filter(x=>x&&typeof x.name==="string"&&x.name.length<=48&&validFilter(x.value)).slice(0,20):[];
listViews();
function storeViews(views){
 try{localStorage.setItem(viewKey,JSON.stringify({...settings,views}))}
 catch{message("Browser storage unavailable.");return false}
 settings.views=views;listViews();return true
}
by("saveView").onclick=()=>{
 const name=by("viewName").value.trim();
 if(!name||settings.views.some(x=>x.name===name))return message("Enter an unused name.");
 if(settings.views.length>=20)return message("Remove a view before saving another.");
 if(storeViews([...settings.views,{name,value:filter}])){
   by("viewList").selectedIndex=settings.views.length-1;by("viewName").value="";message("Applied filters saved.")
 }
};
by("deleteView").onclick=()=>{
 if(storeViews(settings.views.filter((_,i)=>i!==by("viewList").selectedIndex)))message("View removed.")
};
by("loadView").onclick=()=>{
 historyStack.push(filter);setFilter(settings.views[by("viewList").selectedIndex].value);message("View loaded.")
};
by("linkView").onclick=()=>{
 const params=new URLSearchParams({tool:filter.tool,expr:filter.expr});
 for(const key of ["from","to"])if(filter[key])params.set(key,timeLabel(filter[key]));
 by("viewUrl").value=location.origin+location.pathname+"#events?"+params;
 by("viewOutput").hidden=false;by("viewUrl").select()
};
function openLink(){
 if(!location.hash.startsWith("#events?"))return;
 document.querySelector('nav [data-tab="inspector"]').click();
 by("queries").open=true;
 const params=new URLSearchParams(location.hash.slice(8));
 const next={tool:params.get("tool")||"",expr:params.get("expr")||"",from:"",to:""};
 for(const key of ["from","to"])if(params.has(key)){
   const raw=params.get(key),date=new Date(raw);
   if(!Number.isFinite(+date)||date.toISOString()!==raw)return message("Invalid time in filter link.");
   next[key]=new Date(+date-date.getTimezoneOffset()*60000).toISOString().slice(0,16);
   if(Date.parse(next[key])!==+date)return message("Cannot represent this time locally.")
 }
 if(!validFilter(next))return message("Invalid filter link.");
 historyStack.push(filter);setFilter(next);message("Linked filters applied to loaded events.")
}
window.addEventListener("hashchange",openLink);
let filter=emptyFilter();
function setFilter(v){
 by("viewOutput").hidden=true;message("");by("expression").value=v.expr;
 if(v.expr)by("queries").open=true;
 filter=v;by("timeFrom").value=v.from;by("timeTo").value=v.to;by("searchTool").value=v.tool;
 by("undoFilter").disabled=!historyStack.length;
 by("issues").replaceChildren();renderEvents()
}
by("clearQuery").onclick=()=>{historyStack.push(filter);setFilter(emptyFilter())};
by("runQuery").onclick=by("applyFilter").onclick=()=>{
 const next={from:by("timeFrom").value,to:by("timeTo").value,tool:by("searchTool").value,expr:by("expression").value};
 if(next.from&&next.to&&next.from>=next.to){
   by("issues").replaceChildren();const link=create("a","Choose an end after the start",by("issues"));
   link.href="#timeTo";link.onclick=()=>by("timeTo").focus();return
 }
 if(!validFilter(next)){by("queries").open=true;message("Invalid search. Check the fields, term count and dates. Previous filters remain active.");return}
 historyStack.push(filter);setFilter(next)
};
by("undoFilter").onclick=()=>setFilter(historyStack.pop()||emptyFilter());
by("reset").onclick=()=>{
 settings={views:settings.views};listViews();remember();prefs();historyStack.length=0;sortKey="ts";direction=-1;by("events-scroll").style.height="";
 setFilter(emptyFilter());by("checks").textContent="";drawHeader()
};
function visibleKeys(){return Object.keys(columns).filter(k=>!(settings.hidden||[]).includes(k))}
function drawHeader(){
 const tr=by("event-head");tr.replaceChildren();
 for(const key of visibleKeys()){
   const th=create("th","",tr);th.scope="col";
   if(key===sortKey)th.setAttribute("aria-sort",direction===1?"ascending":"descending");
   const button=create("button",columns[key]+(key===sortKey?(direction===1?" ↑":" ↓"):""),th);
   button.onclick=()=>{
     direction=sortKey===key?-direction:1;sortKey=key;drawHeader();renderEvents();
     tr.querySelector("[aria-sort] button").focus();announce("Sorted by "+columns[key]+" "+(direction===1?"ascending":"descending"))
   }
 }
}
function display(row,key){
 if(key==="ts")return timeLabel(row.ts);
 if(key==="gateway_latency_ms")return row[key].toLocaleString(undefined,{maximumFractionDigits:2})+" ms";
 return row[key]||"—"
}
function drawRows(){
 const el=by("events-scroll"),rows=by("rows"),keys=visibleKeys();
 const h=settings.density==="dense"?34:44;
 const first=printAll?0:Math.max(0,Math.floor(el.scrollTop/h)-3);
 const end=printAll?filtered.length:Math.min(filtered.length,first+Math.ceil((el.clientHeight||352)/h)+7);
 rows.replaceChildren();
 const spacer=n=>{if(n>0){const tr=create("tr","",rows);tr.setAttribute("aria-hidden","true");
   const td=create("td","",tr);td.colSpan=keys.length;td.className="spacer";td.style.height=n*h+"px"}};
 spacer(first);
 for(let i=first;i<end;i++){
   const row=filtered[i],tr=create("tr","",rows);tr.setAttribute("aria-rowindex",i+2);
   for(const key of keys){
     const td=create("td","",tr);
     if(key==="decision")td.innerHTML=decisionBadge(row[key]);
     else td.textContent=display(row,key)
   }
 }
 spacer(filtered.length-end);
 el.querySelector("table").setAttribute("aria-rowcount",filtered.length+1)
}
by("events-scroll").onscroll=drawRows;
new ResizeObserver(drawRows).observe(by("events-scroll"));
function compare(){
 for(const side of ["left","right"]){
   const list=by(side+"List");list.replaceChildren();
   const events=filtered.filter(r=>r.trace_id===by(side).value).sort((a,b)=>Date.parse(a.ts)-Date.parse(b.ts));
   for(const r of events)create("li",timeLabel(r.ts)+" · "+r.tool_name+" · "+r.decision,list)
 }
}
by("left").onchange=by("right").onchange=compare;
by("inspectSelection").onclick=()=>document.querySelector("[data-tab=inspector]").click();
function breakdown(){
 const n=filtered.length;
 by("scopeLabel").textContent=(snapshot?"Snapshot":"Loaded events")+" · "+count(n)+" selected · "+count(current.length)+" available";
 const bar=by("distribution"),list=by("outcomeList");
 bar.replaceChildren();list.replaceChildren();
 const totals={ALLOW:0,DENY:0,REQUIRE_HITL:0,OTHER:0};
 for(const r of filtered)totals[Object.hasOwn(totals,r.decision)?r.decision:"OTHER"]++;
 by("distributionSummary").textContent=n?count(totals.ALLOW)+" allowed, "+count(totals.DENY)+" denied, "+count(totals.REQUIRE_HITL)+" for review and "+count(totals.OTHER)+" other.":"No events in this selection.";
 const names={ALLOW:"Allowed",DENY:"Denied",REQUIRE_HITL:"Review required",OTHER:"Other"};
 for(const [key,num] of Object.entries(totals)){
  if(key==="OTHER"&&!num)continue;
  const part=create("span","",bar);
  part.style.width=(n?100*num/n:0)+"%";
  part.dataset.kind=key;
  const item=create("li","",list);
  create("i","",item).dataset.kind=key;
  create("span",names[key],item);
  create("strong",count(num),item);
 }
}
function renderEvents(){
 const matches=compileQuery(filter.expr);
 const from=Date.parse(filter.from),to=Date.parse(filter.to);
 filtered=current.filter(r=> (isNaN(from)||Date.parse(r.ts)>=from)&&(isNaN(to)||Date.parse(r.ts)<to)
    && matches(r) && (r.tool_name+" "+r.server_id).toLowerCase().includes(filter.tool.toLowerCase()));
 filtered.sort((a,b)=>direction*(sortKey==="gateway_latency_ms"?a[sortKey]-b[sortKey]:
   sortKey==="ts"?Date.parse(a.ts)-Date.parse(b.ts):a[sortKey].localeCompare(b[sortKey])));
 const denied=filtered.filter(r=>["DENY","REQUIRE_HITL"].includes(r.decision)).length;
 breakdown();
 by("k-blocked").textContent=count(denied);
 by("k-blocked").previousElementSibling.textContent="Blocked / review · loaded selection";
 by("summary").textContent=filtered.length?count(filtered.length)+" of "+count(current.length)+" events · "+count(denied)+" blocked or awaiting review":
   current.length?"No matching events. Adjust the filters or reset the view.":"No events yet. Open a snapshot or run a tool through the Sentinel proxy.";
 by("events-scroll").scrollTop=0;drawRows();
 const ids=[...new Set(filtered.map(r=>r.trace_id).filter(Boolean))];
 for(const side of ["left","right"]){
   const el=by(side),old=el.value;el.replaceChildren();
   for(const id of ids)el.add(new Option(id,id));
   el.value=ids.includes(old)?old:(ids[side==="right"?1:0]||ids[0]||"")
 }
 if(by("comparison").open)compare()
}
by("comparison").ontoggle=compare;
function normalize(list){
 if(!Array.isArray(list))throw Error("shape");
 return list.map(r=>{
   const clean={};
   for(const k of Object.keys(columns))clean[k]=String(r[k]??"");
   clean.gateway_latency_ms=Number(r.gateway_latency_ms??0);
   if(!Number.isFinite(clean.gateway_latency_ms)||!Number.isFinite(Date.parse(clean.ts))||!clean.tool_name)throw Error("row");
   clean.event_id=String(r.event_id??"");return clean
 })
}
function showSource(){
 by("source").textContent=snapshot?"Local event snapshot · other panels frozen":paused?"Live feed paused":"Live workspace";
 by("pause").disabled=snapshot;by("refreshBtn").disabled=snapshot||refreshing;
 const seen=new Set(current.map(e=>e.event_id));
 const buffered=(pending||[]).filter(e=>!seen.has(e.event_id)).length;
 by("pause").textContent=paused?"Resume ("+count(buffered)+" new)":"Pause updates"
}
by("file").onchange=async e=>{
 const file=e.target.files[0];if(!file)return;
 try{
   const data=JSON.parse(await file.text());
   const rows=normalize(data.events??data.rows??data);
   epoch++;paused=false;pending=null;snapshot=true;current=rows;historyStack.length=0;showSource();setFilter(emptyFilter());
   fresh("inspector","Snapshot loaded")
 }catch{by("issues").textContent="Invalid snapshot. Select JSON events with tool names and timestamps."}
 e.target.value=""
};
by("saveHtml").onclick=()=>{
 const doc=document.implementation.createHTMLDocument("Sentinel event report");
 const charset=doc.createElement("meta");charset.setAttribute("charset","utf-8");doc.head.prepend(charset);
 const csp=doc.createElement("meta");csp.httpEquiv="Content-Security-Policy";csp.content="default-src 'none'; style-src 'unsafe-inline'";doc.head.append(csp);
 create("style","body{font:16px/1.5 system-ui;color:#102731;margin:3vw}table{border-collapse:collapse;width:100%}td,th{padding:.6rem;border-bottom:1px solid #ccd;text-align:left;overflow-wrap:anywhere}th{background:#07171f;color:#69f6c2;position:sticky;top:0}tr:nth-child(even){background:#eff5f4}",doc.head);
 create("h1","Sentinel event report",doc.body);
 create("p",by("summary").textContent,doc.body);
 const table=create("table","",doc.body),head=table.createTHead().insertRow(),keys=visibleKeys();
 if(!keys.length){announce("Choose at least one column first");return}
 for(const key of keys)create("th",columns[key],head);
 const body=table.createTBody();
 for(const row of filtered){
  const tr=body.insertRow();
  for(const key of keys)tr.insertCell().textContent=row[key];
 }
 const a=document.createElement("a");a.download="sentinel-report.html";
 a.href=URL.createObjectURL(new Blob(["<!doctype html>",doc.documentElement.outerHTML],{type:"text/html"}));
 a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
by("exportEvents").onclick=()=>{
 const file=new Blob([JSON.stringify({events:filtered},null,2)],{type:"application/json"});
 const a=document.createElement("a");a.download="sentinel-events.json";a.href=URL.createObjectURL(file);a.click();
 setTimeout(()=>URL.revokeObjectURL(a.href),1000)
};
by("live").onclick=()=>{epoch++;snapshot=false;paused=false;current=[];showSource();setFilter(emptyFilter());refreshAll()};
function pause(){
 if(snapshot)return;
 paused=!paused;
 if(!paused&&pending){current=pending;pending=null;renderEvents();fresh("inspector")}
 showSource()
}
by("pause").onclick=pause;
async function loadEvents(){
 if(fetching||snapshot)return;
 const ticket=epoch;fetching=true;
 try{
   const rows=normalize((await fetchPanel("/api/events?limit=500")).events);
   if(ticket!==epoch||snapshot)return;
   if(paused)pending=rows;
   else if(JSON.stringify(current)!==JSON.stringify(rows)||!by("summary").textContent){current=rows;renderEvents()}
   showSource();unavailable.delete("inspector");if(!paused)fresh("inspector")
 }finally{fetching=false}
}

function focusMode(on){
 document.body.classList.toggle("focusMode",on);
 for(const b of document.querySelectorAll(".focusToggle"))b.textContent=on?"Exit focus":"Focus view";
 by("main").style.maxWidth=on?"none":by("width").value+"px"
}
for(const key of panels){
 const bar=create("div","");bar.className="panelTools";by("tab-"+key).prepend(bar);
 const label=create("span","Waiting for first update",bar);label.id="fresh-"+key;
 const button=create("button","Focus view",bar);button.className="focusToggle";
 button.onclick=()=>focusMode(!document.body.classList.contains("focusMode"))
}
function fresh(panel,text="Updated"){
 by("fresh-"+panel).textContent=text+" · "+new Date().toLocaleTimeString()
}
function graphKeys(){
 const svg=by("graph-svg"),nodes=[...svg.querySelectorAll("g")];
 if(!graphModel||nodes.length!==graphModel.nodes.length)return;
 const ids=graphModel.nodes.map(n=>n.id);
 let info=by("graphInfo");
 if(!info){info=create("p","",svg.parentElement.parentElement);info.id="graphInfo";info.className="sub"}
 info.textContent=count(ids.length)+" nodes and "+count(graphModel.edges.length)+" directed links. Right follows outgoing links, left follows incoming links. Up and down cycle neighbors.";
 nodes.forEach((node,i)=>{
   const related=(out)=>graphModel.edges.filter(e=>e[out?"src":"dst"]===ids[i]).map(e=>ids.indexOf(e[out?"dst":"src"]));
   const neighbors=[...new Set([...related(true),...related(false)])];
   node.setAttribute("tabindex","0");node.setAttribute("role","button");node.setAttribute("aria-label",graphModel.nodes[i].label);
   node.onclick=node.onfocus=()=>{info.textContent=graphModel.nodes[i].label+" · Linked to "+neighbors.map(n=>graphModel.nodes[n].label).join(", ")};
   let cursor=0;
   node.onkeydown=e=>{
     if(!e.key.startsWith("Arrow")||!neighbors.length)return;
     e.preventDefault();
     if(e.key==="ArrowUp"||e.key==="ArrowDown"){
       cursor=(cursor+(e.key==="ArrowUp"?-1:1)+neighbors.length)%neighbors.length;
       info.textContent="Selected neighbor "+graphModel.nodes[neighbors[cursor]].label;
     }else{
       const choices=related(e.key==="ArrowRight");
       if(choices.length)nodes[choices.includes(neighbors[cursor])?neighbors[cursor]:choices[0]].focus()
     }
   }
 })
}
function showChoices(){
 const box=by("choices");box.replaceChildren();
 for(const tab of tabs){
   if(!tab.textContent.toLowerCase().includes(by("query").value.toLowerCase()))continue;
   const b=create("button",tab.textContent,box);
   b.onclick=()=>{by("commands").close();focusMode(false);tab.click();tab.focus()}
 }
}
function palette(help=false){
 lastFocus=document.activeElement;
 by("query").value="";by("query").hidden=help;by("choices").hidden=help;
 by("commandTitle").textContent=help?"Keyboard shortcuts":"Find a view";
 by("keys").textContent="Ctrl / Cmd + K opens search. ? opens this guide. Escape closes dialogs or focus mode. Space pauses the event feed when focus is outside controls.";
 showChoices();by("commands").showModal();by(help?"close":"query").focus()
}
by("commands").onclose=()=>lastFocus?.focus();
by("query").oninput=showChoices;
by("query").onkeydown=e=>{if(e.key==="Enter")by("choices").firstElementChild?.click()};
by("close").onclick=()=>by("commands").close();
by("palette").onclick=()=>palette();
by("help").onclick=()=>palette(true);
document.addEventListener("keydown",e=>{
 if(by("commands").open)return;
 if(e.key==="Escape")focusMode(false);
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){e.preventDefault();palette();return}
 if(e.target.closest("input,textarea,button,select,summary,a"))return;
 if(e.key==="?")palette(true);
 if(e.code==="Space"){e.preventDefault();pause()}
});
by("print").onclick=()=>window.print();
window.addEventListener("beforeprint",()=>{printAll=true;drawRows()});
window.addEventListener("afterprint",()=>{printAll=false;drawRows()});
function luminance(hex){
 const values=hex.trim().slice(1).match(/../g).map(x=>parseInt(x,16)/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4);
 return values[0]*.2126+values[1]*.7152+values[2]*.0722
}
by("auditView").onclick=()=>{
 const vars=getComputedStyle(root);
 const bg=luminance(vars.getPropertyValue("--surface"));
 const contrasts=["text","muted","cyan","rose","emerald","amber"].map(k=>{
   const fg=luminance(vars.getPropertyValue("--"+k));return k+" "+((Math.max(bg,fg)+.05)/(Math.min(bg,fg)+.05)).toFixed(2)+":1"
 });
 const small=[...document.querySelectorAll("button,summary,select,input")].filter(el=>el.offsetWidth&&(el.offsetWidth<24||el.offsetHeight<24));
 const targets=[...document.querySelectorAll("button,summary,select,input")].filter(el=>el.offsetWidth).map(el=>el.getBoundingClientRect()).sort((a,b)=>a.top-b.top);
 let crowded=0;
 for(let i=0;i<targets.length;i++){
   const a=targets[i];
   for(let j=i+1;j<targets.length&&targets[j].top<a.bottom+8;j++){
     const b=targets[j];
     if(b.left<a.right+8&&a.left<b.right+8)crowded++;
   }
 }
 const missing=[...panels,"palette","settings","reset","print","compare","applyFilter","undoFilter","exportEvents","saveHtml","inspectSelection","help","auditView","live"].filter(k=>!labels[k]);
 by("checks").textContent="Contrast on panel background · "+contrasts.join(" / ")+". Targets under 24 px: "+small.length+
   ". Pairs less than 8 px apart: "+crowded+". Missing labels: "+(missing.join(", ")||"none")
};
async function update(panel,fn){
 try{
   await fn();
   if(panel==="graph")graphKeys();
   if(panel!=="inspector"){unavailable.delete(panel);fresh(panel)}
   if(panel==="overview"&&current.length)renderEvents()
 }catch{
   unavailable.add(panel);
   by("fresh-"+panel).textContent="Unavailable · Check the local server and response format. Refresh to retry."
 }finally{showHealth()}
}
let refreshing=false,refreshQueued=false;
async function refreshAll(){
 if(snapshot)return;
 if(refreshing){refreshQueued=true;return}
 refreshing=true;
 by("refreshBtn").disabled=true;
 by("main").setAttribute("aria-busy","true");
 try{
 await Promise.all([["overview",loadOverview],["graph",loadGraph],["intel",loadIntel],["inspector",loadEvents],
                    ["eval",loadEval],["gov",loadGov]].map(([key,fn])=>update(key,fn)));
 }finally{
   refreshing=false;
   by("refreshBtn").disabled=snapshot;
   by("main").setAttribute("aria-busy","false");
 }
 if(refreshQueued){refreshQueued=false;return refreshAll()}
 announce("Refresh complete. Last update times are shown on each panel.")
}
by("refreshBtn").onclick=refreshAll;
async function start(){
 try{labels=await(await fetch("/labels.json")).json()}catch{announce("Using built-in English labels")}
 prefs();showSource();
 const startTab=[...tabs].find(btn=>btn.dataset.tab===settings.startView);
 if(startTab)startTab.click();
 openLink();
 await refreshAll();
 setInterval(()=>{if(!snapshot&&!refreshing&&!document.hidden)update("inspector",loadEvents)},10000)
}
start()
