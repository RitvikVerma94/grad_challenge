import { Check, Field, Section } from './components';

export default function ApiExpectations({ count, onCountChange }: { count: number; onCountChange: (count: number) => void }) {
  return <Section title="Optional API expectations">
    <p className="muted">Add APIs whose expected behaviour you already know. The application also discovers APIs automatically during assessment.</p>
    <Field label="Number of API expectations" hint="Choose 0–20. Each API gets its own URL, expected response and optional checks. Leave 0 for automatic discovery only.">
      <input type="number" min="0" max="20" step="1" value={count}
        onChange={event => onCountChange(Math.max(0, Math.min(20, Math.floor(Number(event.target.value)))))} />
    </Field>
    {Array.from({ length: count }, (_, index) => {
      const name = (key: string) => `api-${index}-${key}`;
      return <Section title={`API expectation ${index + 1}`} key={index} open>
        <Field label="Test ID" hint="A unique name for this test, using letters, numbers, hyphens or underscores. Example: list_products.">
          <input name={name('id')} required placeholder="Example: list_products" pattern={'[a-zA-Z0-9_\\-]{1,40}'} maxLength={40} defaultValue={`api_${index + 1}`} />
        </Field>
        <div className="grid api-fields">
          <Field label="Method" hint="GET reads data; HEAD reads headers; OPTIONS checks supported communication options. Configure writes through form journeys.">
            <select name={name('method')}><option>GET</option><option>HEAD</option><option>OPTIONS</option></select>
          </Field>
          <Field label="Endpoint URL" hint="The full API address, including query values if needed. Example: https://app.example.com/api/products?page=1. It must be within the allowed scope.">
            <input name={name('url')} type="url" required placeholder="Example: https://app.example.com/api/products" />
          </Field>
          <Field label="Expected status" hint="The HTTP response code this request should return. Example: 200 for success or 401 when sign-in is required.">
            <input name={name('expected')} type="number" placeholder="Example: 200" min="100" max="599" required defaultValue="200" />
          </Field>
        </div>
        <Field label="JSON request body (optional)" hint={'Usually blank for read requests. If required by this API, enter a JSON object or list, for example {"filter":"active"}.'}>
          <textarea name={name('body')} className="code-input" placeholder={'Example:\n' + JSON.stringify({ filter: 'active' }, null, 2)} />
        </Field>
        <Check name={name('requires_auth')} hint="Enable when access requires credentials. An additional request without credentials checks whether anonymous access is rejected.">This endpoint requires authentication; also test without credentials.</Check>
        <Section title="Response checks (optional)">
          <Field label="Expected JSON schema (optional)" hint={'Describe the required response structure as a JSON Schema object. Example: {"type":"object","required":["items"]}. Leave blank to skip this check.'}>
            <textarea name={name('schema')} className="code-input" rows={8} placeholder={'Example:\n' + JSON.stringify({
              type: 'object', required: ['items'], properties: { items: { type: 'array' } },
            }, null, 2)} />
          </Field>
          <Field label="Response-time limit in milliseconds (0 disables)" hint="Enter the longest acceptable response time. Example: 2000 means 2 seconds. Use 0 to skip the timing check.">
            <input name={name('max_ms')} type="number" placeholder="Example: 2000" min="0" max="120000" defaultValue="0" />
          </Field>
        </Section>
      </Section>;
    })}
    <Field label="Import OpenAPI JSON / YAML (optional)" hint="Upload your API specification as a .json, .yaml or .yml file, up to 500 KB. It describes endpoints and response contracts. Bundle any references in the file; external references are unsupported.">
      <input name="openapi" type="file" accept=".json,.yaml,.yml" />
    </Field>
    <p className="muted">Manually entered and imported API expectations share a 20-test limit. Supported specifications also generate valid, boundary and invalid-input cases. Missing expected rejection rules are reported as inconclusive.</p>
  </Section>;
}
