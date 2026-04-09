interface EnvVarFormValues {
  orgId: string;
  securityScanId: string;
  scanRunId: string;
}

interface Props {
  values: EnvVarFormValues;
  onChange: (values: EnvVarFormValues) => void;
}

function generateRunId(profile: string): string {
  const now = new Date();
  const d = now.toISOString().replace(/[-T:]/g, '').slice(0, 13).replace('T', '');
  return `${profile}-${d.slice(0, 8)}-${d.slice(8)}`;
}

export default function EnvVarForm({ values, onChange }: Props) {
  const set = (key: keyof EnvVarFormValues) => (e: React.ChangeEvent<HTMLInputElement>) =>
    onChange({ ...values, [key]: e.target.value });

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
      <div>
        <label className="label">ORG_ID <span className="text-wa-red">*</span></label>
        <input
          className="input"
          placeholder="acme-corp"
          value={values.orgId}
          onChange={set('orgId')}
          required
        />
        <p className="mt-1 text-xs text-wa-muted">Customer or org identifier</p>
      </div>

      <div>
        <label className="label">SECURITY_SCAN_ID <span className="text-wa-red">*</span></label>
        <input
          className="input"
          placeholder="q2-audit"
          value={values.securityScanId}
          onChange={set('securityScanId')}
          required
        />
        <p className="mt-1 text-xs text-wa-muted">Label for this scan engagement</p>
      </div>

      <div>
        <label className="label">SCAN_RUN_ID <span className="text-wa-red">*</span></label>
        <div className="flex gap-2">
          <input
            className="input"
            placeholder="owasp-20260404-143000"
            value={values.scanRunId}
            onChange={set('scanRunId')}
            pattern="[a-zA-Z0-9_\-]+"
            required
          />
          <button
            type="button"
            title="Auto-generate"
            onClick={() => onChange({ ...values, scanRunId: generateRunId('scan') })}
            className="btn-ghost px-2 text-lg"
          >
            ⟳
          </button>
        </div>
        <p className="mt-1 text-xs text-wa-muted">Unique run ID — alphanumeric + dashes only</p>
      </div>
    </div>
  );
}
