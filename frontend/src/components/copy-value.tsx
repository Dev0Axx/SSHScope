import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { Button } from "./ui/button";
import { usePreferences } from "../preferences";

export function CopyValue({ value, label }: { value: string; label: string }) {
  const { text } = usePreferences();
  const [copied, setCopied] = useState<{ value: string; success: boolean }>();
  const outcome = copied?.value === value ? copied : undefined;
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied({ value, success: true });
    } catch {
      setCopied({ value, success: false });
    }
  }
  return <div className="copy-value">
    <code>{value}</code>
    <Button variant="ghost" size="icon" aria-label={label} title={label} onClick={() => { void copy(); }}>
      {outcome?.success ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
    </Button>
    {outcome && <span className={outcome.success ? "copy-ok" : "copy-error"} role="status">
      {outcome.success ? text.copied : text.copyFailed}
    </span>}
  </div>;
}
