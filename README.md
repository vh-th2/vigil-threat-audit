## Configuration & Model Lifecycle

LLM API providers periodically update and deprecate model endpoints. This project defaults to `gemini-3.6-flash`, but supports zero-code model swapping via environment variables.

### Overriding the Model ID

If Google announces deprecation or you wish to benchmark across other tiers, set `GEMINI_MODEL` in your `.env`:

```env
GEMINI_MODEL=gemini-3.6-flash
```

Or pass it inline before executing:

```bash
# Linux / macOS / WSL
GEMINI_MODEL="gemini-3.6-flash" python vigil_demo.py

# Windows PowerShell
$env:GEMINI_MODEL="gemini-3.6-flash"; python vigil_demo.py
```

Check the official [Gemini API Model Deprecations Schedule](https://ai.google.dev/gemini-api/docs/deprecations) for current active endpoints.