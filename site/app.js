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
  el("copy").onclick=async()=>{
    try{await navigator.clipboard.writeText(el("install").textContent);el("copy").textContent="Copied"}
    catch{window.getSelection().selectAllChildren(el("install"));el("copy").textContent="Use Ctrl/Cmd + C"}
    setTimeout(()=>el("copy").textContent="Copy commands",2400);
  };
  selectStage(document.querySelector(location.hash==="#graph"?"#graph":"[data-stage]"));
  render();
}
if(typeof module!=="undefined")module.exports={evaluateOrder};
