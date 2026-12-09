import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { setToken } from "../lib/api";
import { Logo } from "../components/Layout";

/** Shown when the server requires ESQA_API_TOKEN and none (or a wrong one) is stored. */
export default function TokenGate() {
  const [t, setT] = useState("");
  const qc = useQueryClient();
  const navigate = useNavigate();
  return (
    <div className="grid min-h-screen place-items-center px-4">
      <div className="card w-full max-w-sm p-6">
        <div className="mb-5"><Logo /></div>
        <h1 className="mb-1 flex items-center gap-2 text-[16px] font-semibold"><KeyRound size={16} />Erişim belirteci</h1>
        <p className="mb-4 text-[12.5px] text-muted">Bu sunucu API belirteci ile korunuyor. Yöneticinizden <span className="mono">ESQA_API_TOKEN</span> değerini alın.</p>
        <form onSubmit={(e) => { e.preventDefault(); setToken(t.trim()); qc.clear(); navigate("/", { replace: true }); }}>
          <input className="input mono mb-3" type="password" autoFocus value={t} onChange={(e) => setT(e.target.value)} placeholder="belirteç" />
          <button className="btn-primary w-full justify-center" disabled={!t.trim()}>Giriş</button>
        </form>
      </div>
    </div>
  );
}
