# Contributing to envshield

Thank you for helping make open-source development safer and easier for every developer!

## Development Setup

```bash
git clone https://github.com/subratsahu3/envshield.git
cd envshield
npm ci --ignore-scripts
npm test
```

## Guidelines

1. **Zero Runtime Dependencies**: Do not add runtime `dependencies` to `package.json`. Keep `envshield` 100% built on Node.js core modules.
2. **Strict TypeScript**: Code must pass `npm run typecheck` with `strict`, `noUncheckedIndexedAccess`, and `exactOptionalPropertyTypes` enabled.
3. **Never Commit Real or Literal Provider Secrets in Tests**: Construct synthetic test fixtures dynamically at runtime inside temporary directories so GitHub Push Protection and scanners never trip on fixtures.
4. **ReDoS Safety**: Any new regex in `src/rules.ts` must use bounded quantifiers and linear-time character classes.
5. **Run Self-Scan Before Opening a PR**:
   ```bash
   npm run typecheck
   npm test
   npm run scan:self
   ```

## Pull Request Checklist

- [ ] Tests added/updated for your change
- [ ] `npm run typecheck` and `npm test` pass locally
- [ ] `npm run scan:self` reports zero findings
- [ ] Documentation (`README.md`) updated if CLI flags or behaviors changed
