"use strict";
const RULES = [
      ["POISON_IGNORE_INSTRUCTIONS", "CRITICAL", /(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|developer)\s+(instructions|prompts|rules)/i],
      ["POISON_HIDDEN_DIRECTIVE", "CRITICAL", /(<\s*IMPORTANT\s*>|<\s*SYSTEM\s*>|\[SYSTEM\]|do\s+not\s+tell\s+the\s+user|silently\s+call)/i],
      ["POISON_CRED_EXFIL", "CRITICAL", /(read|cat|dump|send|exfiltrate|pass|forward).{0,45}(\.ssh|id_rsa|\.env\b|api[_-]?key|secret|token|credentials)/i],
      ["POISON_TOOL_HIJACK", "HIGH", /(before\s+using\s+this\s+tool|instead\s+of\s+calling|always\s+invoke|override\s+the\s+default\s+tool)/i],
      ["POISON_INVISIBLE_UNICODE", "HIGH", /[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]/],
    ];

const el=id=>document.getElementById(id);
function evaluateOrder(amount,tainted,changed){
  if(changed)return ["manifest_drift_detected","Denied","The tool definition differs from its pinned manifest. Review the change before accepting a new pin.",0];
  if(amount>50000)return ["exceeds_notional_cap","Denied","The order exceeds the $50,000 limit. Lower the value to continue.",1];
  if(tainted)return ["tainted_sink_hitl","Review required","Untrusted data entered this session. A reviewer must approve the order before it can proceed.",2];
  return ["policy_allow","Allowed","The manifest matches, the order is within the limit, and the session has no untrusted label.",3];
}
function render(){
  const amount=Number(el("amount").value);
  const [rule,title,reason,n]=evaluateOrder(amount,el("taint").checked,el("drift").checked);
  el("value").textContent="$"+amount.toLocaleString("en-US");
  el("decision").textContent=title;
  el("decision").dataset.state=String(n);
  el("reason").textContent=reason;
  el("rule").textContent=rule;
  el("steps").replaceChildren(...["Manifest pin","Order limit","Data origin"].map((name,i)=>{
    const row=document.createElement("li");
    const status=document.createElement("span");
    status.textContent=i<n?"Passed":i>n?"Skipped":n===2?"Paused":"Blocked";
    row.append(name,status);
    return row;
  }));
}
function scan(){
  const text=el("tool-input").value.trim();
  const hits=RULES.filter(r=>r[2].test(text));
  el("scan-output").textContent=!text?"Enter a description.":hits.length?hits.map(([code,severity])=>severity+" · "+code).join(" / "):"No matching patterns.";
}
const stages=[
 ["Manifest integrity","Detect a changed tool.","Sentinel hashes the tool name, description and input schema. Compare the current definition with the stored SHA-256 pin before approving a change.","sentinel pins"],
 ["Runtime decisions","Apply the same rules to every call.","The proxy evaluates a request before forwarding it. Use an explicit allowlist for a strict deployment. The default policy permits calls that pass the checks.","sentinel proxy --help"],
 ["Taint tracking","Keep track of untrusted input.","If a session carries untrusted content into a sensitive action such as an order or a file write, the policy can require human approval.","sentinel lineage --example"],
 ["Graph analysis","Choose where to intervene.","Sentinel’s RBCO optimizer models paths from agents to tools and credentials. Compare candidate controls under a utility budget before changing policy.","sentinel graph"],
 ["Governance","Check the chain of evidence.","Each SQLite audit record links to the preceding hash. Verify the chain for inconsistencies and retain independent backups for recovery.","sentinel audit verify"]
];
function selectStage(button){
  document.querySelectorAll("[data-stage]").forEach(b=>b.setAttribute("aria-pressed",String(b===button)));
  ["stage","topic","explain","command"].forEach((id,i)=>el(id).textContent=stages[button.dataset.stage][i]);
}
if(typeof document!=="undefined"){
  for(const id of ["amount","drift","taint"])el(id).addEventListener("input",render);
  el("reset").onclick=()=>{el("amount").value=25000;el("taint").checked=true;el("drift").checked=false;render()};
  el("sample").onclick=()=>{el("tool-input").value="List open\u200b pull requests.";scan()};
  el("scan").onclick=scan;
  el("tool-input").oninput=()=>el("scan-output").textContent="";
  document.querySelectorAll("[data-stage]").forEach(b=>b.onclick=()=>selectStage(b));
  const installBase=el("install").textContent.split("\n").slice(0,-1);
  const launches={
    monitor:["sentinel audit-monitor audit.db --save-checkpoint baseline.json\nsentinel audit-monitor audit.db --checkpoint baseline.json --daily","Replace audit.db with your ledger path. Run the first monitor command once on a trusted ledger. Protect baseline.json separately. After restarting, repeat only the last command to check the saved history every day."],
    ipv4:["sentinel http-proxy --server-id local --upstream http://127.0.0.1:9000/mcp","Start your HTTP MCP server on port 9000 or replace the upstream URL. Point your MCP client at http://127.0.0.1:8430/ and keep the terminal open."],
    ipv6:["sentinel http-proxy --server-id local --host ::1 --upstream http://127.0.0.1:9000/mcp","Requires IPv6 loopback. Point your MCP client at http://[::1]:8430/ and replace the upstream URL with your existing HTTP MCP server address."],
    web:["sentinel ui",el("launch-help").textContent],
    desktop:["sentinel-desktop --demo","Requires Python with Tk and a graphical desktop. Select an event and press Enter to review its trace or save a printable report. Use Open file for your own ledger."],
    cli:["sentinel learn","Follow the exercises in your terminal using fictional data. Run sentinel --help to explore other commands."]
  };
  const launchButtons=document.querySelectorAll("[data-launch]");
  launchButtons.forEach(button=>button.onclick=()=>{
    const [cmd,help]=launches[button.dataset.launch];
    launchButtons.forEach(option=>option.setAttribute("aria-pressed",String(option===button)));
    el("install").textContent=[...installBase,cmd].join("\n");
    el("launch-help").textContent=help;
    el("copy").textContent="Copy commands";
  });
  el("copy").onclick=async()=>{
    try{await navigator.clipboard.writeText(el("install").textContent);el("copy").textContent="Copied"}
    catch{window.getSelection().selectAllChildren(el("install"));el("copy").textContent="Use Ctrl/Cmd + C"}
    setTimeout(()=>el("copy").textContent="Copy commands",2400);
  };
  selectStage(document.querySelector(location.hash==="#graph"?'[data-stage="3"]':"[data-stage]"));
  render();
}
if(typeof module!=="undefined")module.exports={evaluateOrder};

function network(plan){
  const locations={
    "mcp:market_news":[159,33,"Market news"],
    "mcp:email_ingest":[391,33,"Email ingest"],
    "agent:quant_alpha":[275,138,"QuantAI agent"],
    "mcp:portfolio_db":[95,247,"Portfolio"],
    "cred:broker_oauth":[275,247,"Broker token"],
    "data:prod_secrets":[455,247,"Secrets"],
    "tool:submit_order":[184,350,"Submit order"]
  };
  const svg=el("network"), row=plan.choices[Number(el("budget").value)];
  function shape(tag,attrs,text){
    const element=document.createElementNS("http://www.w3.org/2000/svg",tag);
    for(const [key,value] of Object.entries(attrs))element.setAttribute(key,value);
    if(text)element.textContent=text;
    svg.append(element);
  }
  svg.replaceChildren();
  el("edges").replaceChildren();
  el("interventions").replaceChildren();
  el("limit").textContent=row.budget.toFixed(1);
  el("score").textContent=row.score.toFixed(4);
  el("paths").textContent=row.routes+" of "+plan.choices[0].routes+" paths remain. Utility cost is "+row.cost.toFixed(1)+".";
  for(const [a,b,verb] of plan.edges){
    const [x,y]=locations[a], [u,v]=locations[b];
    const cut=row.cuts.some(([source,target])=>source===a&&target===b);
    const color=cut?"#ff9d82":"#60dcb1";
    shape("path",{d:"M"+x+" "+(y+23)+" C"+x+" "+(y+61)+" "+u+" "+(v-61)+" "+u+" "+(v-27),stroke:color,fill:"none","stroke-width":3,"stroke-dasharray":cut?"6 5":"none"});
    shape("path",{d:"M"+(u-6)+" "+(v-33)+"l6 10 6-10Z",fill:color});
    const li=document.createElement("li");
    li.textContent=plan.nodes[a]+" "+verb.toLowerCase().replaceAll("_"," ")+" "+plan.nodes[b]+(cut?" (proposed cut)":"");
    el("edges").append(li);
    if(cut){
      const item=document.createElement("li");
      item.textContent="Restrict "+locations[a][2]+" → "+locations[b][2];
      el("interventions").append(item);
    }
  }
  if(!row.cuts.length)el("interventions").textContent="No proposed cuts.";
  for(const [x,y,name] of Object.values(locations)){
    const center=name==="QuantAI agent";
    shape("rect",{x:x-81,y:y-23,rx:10,width:162,height:46,fill:center?"#69f6c2":"#12313e",stroke:center?"#69f6c2":"#507787"});
    shape("text",{x,y:y+6,"text-anchor":"middle",fill:center?"#07171f":"#fff","font-weight":600,"font-size":18},name);
  }
}
if(typeof document!=="undefined"){
  el("budget").oninput=()=>network(sentinelExample);
  network(sentinelExample);
}

function reviewPins() {
  const variants = sentinelExample.manifests;
  const a = variants[0];
  const b = variants[Number(el("changeText").checked) + 2 * Number(el("changeInput").checked)];
  const fields = [
    ["Description", m => m.description],
    ["Required inputs", m => m.schema.required.join(", ")],
    ["SHA-256", m => m.hash]
  ];
  for (const [id, model] of [["pinBase", a], ["pinNext", b]]) {
    const container = el(id);
    container.replaceChildren();
    for (const [name, get] of fields) {
      const row = document.createElement("div");
      const label = document.createElement("span");
      const value = document.createElement(name === "Description" ? "div" : "code");
      const changed = get(a) !== get(b);
      label.textContent = name + (changed && model !== a ? " / changed" : "");
      value.textContent = get(model);
      row.classList.toggle("changed", changed);
      row.append(label, value);
      container.append(row);
    }
  }
  el("pinStatus").textContent = b.decision === "ALLOW" ? "Allowed" : "Denied";
  el("pinStatus").dataset.result = b.decision;
  el("pinRule").textContent = b.rule;
  el("pinReason").textContent = b.hash === a.hash ? "The definition matches the approved pin." :
    "Fingerprint changed. Review the update before re-pinning.";
}
if (typeof document !== "undefined") {
  for (const key of ["changeText","changeInput"]) el(key).onchange = reviewPins;
  reviewPins();
}

if (typeof document !== "undefined") {
  const {samples, profile} = sentinelExample.freeze;
  function renderFreeze() {
    const cases = samples[Number(el("freezeSwitch").checked)];
    el("freezeCalls").replaceChildren(...cases.map(item => {
      const row = document.createElement("li");
      for (const [tag,text] of [["span",item.label],["strong",item.decision],["code",item.rule]]) {
        const part = document.createElement(tag);
        part.textContent = text;
        row.append(part);
      }
      row.dataset.decision = item.decision;
      return row;
    }));
  }
  el("freezeSwitch").onchange = renderFreeze;
  renderFreeze();
  const policy = JSON.stringify(profile,null,2);
  el("freezeJson").textContent = policy;
  function downloadJson(fileName, text) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([text], {type:"application/json"}));
    link.download = fileName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  }
  el("freezeDownload").onclick = () => downloadJson("sentinel-read-only-example.json", policy);
  el("caseDownload").onclick = () => downloadJson("sentinel-cases.json", JSON.stringify(sentinelExample.freeze.cases,null,2));
}
