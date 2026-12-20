# Contributing to Attack Path Visualizer

Thank you for your interest in contributing to Attack Path Visualizer!

Contributions that improve Nmap XML compatibility, evidence traceability, accessibility, usability, and test coverage are welcome.

## Getting Started

### Prerequisites

- Node.js 20.x or later
- npm 10.x or later
- Git

### Set Up the Project

```bash
git clone https://github.com/root-amar/attack-path-visualizer.git
cd attack-path-visualizer
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.

## Before Making Changes

1. Check existing issues and pull requests to avoid duplicating work.
2. For substantial changes, open an issue first to discuss the proposed approach.
3. Keep changes focused and consistent with the existing project architecture.
4. Do not include real scan data, credentials, private keys, tokens, or other sensitive information in commits.
5. Only use Nmap against systems you own or are explicitly authorized to assess.

## Development Checks

Before submitting a pull request, run the relevant checks:

```bash
npx vitest run
npx tsc --noEmit
npx eslint .
npm run build
npm audit
```

Please resolve any failures introduced by your changes. If a check cannot be completed, mention that clearly in your pull request.

## Contribution Guidelines

- Preserve the client-side and local-first processing model.
- Keep imported Nmap evidence separate from analyst interpretations and annotations.
- Avoid presenting inferred vulnerabilities or attack paths as confirmed facts.
- Include or update tests when changing parsing, analysis, validation, or other core functionality.
- Consider accessibility, keyboard navigation, and clear error handling when modifying the interface.
- Update documentation when changing setup instructions, features, or limitations.

## Submitting a Pull Request

1. Create a new branch from the latest `main` branch.
2. Make your changes in that branch.
3. Run the relevant development checks.
4. Commit your changes with a clear, descriptive message.
5. Push your branch to your GitHub repository.
6. Open a pull request targeting the `main` branch.
7. Explain what changed, why it was needed, and how it was tested.

## Pull Request Checklist

- [ ] The change addresses a clear issue or improvement.
- [ ] Relevant tests have been added or updated.
- [ ] TypeScript and lint checks pass.
- [ ] The production build succeeds.
- [ ] Documentation has been updated where necessary.
- [ ] No secrets, credentials, or private assessment data are included.

Thank you for helping improve Attack Path Visualizer!
