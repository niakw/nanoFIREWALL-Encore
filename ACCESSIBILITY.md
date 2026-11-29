# Accessibility

nanoFirewall Encore is currently a **command-line/native PS5 payload and a documentation repository**. It has no project-owned graphical application or web interface. Our accessibility priorities therefore concern **clear documentation, understandable runtime logs, and bug-reporting workflows**.

## Priorities

- Explain policy modes and risks in plain language, alongside the exact technical names developers need.
- Use text labels (for example `NOT_ACTIVE`, `REFUSED`, `RESTORED`) rather than color alone to describe the network state.
- Provide architecture and shutdown sequences in readable Markdown text as well as diagrams.
- Keep firmware/version, error stage and recovery instructions visible without requiring screenshots.
- Avoid claiming conformance to standards we have not independently evaluated.

## Contributor expectations

When changing a README diagram or user-facing status, include an accompanying text explanation, descriptive headings and accessible link titles. Maintain text equivalents for the architecture diagram. Avoid unexplained icon-only signals and overly verbose console output containing private network data.

## Reporting an accessibility barrier

Use a [GitHub issue](https://github.com/niakw/nanoFIREWALL-Encore/issues) for documentation or user-experience barriers. Describe which page or task is difficult, the preferred alternative format, and optionally the operating system/browser/assistive technology involved. Screenshots are optional; no disability disclosure is required. Do not post identifiable console or network data.

## Known limitations

The console's payload manager interface is not controlled by this repository, and the project cannot claim screen-reader support or native graphical accessibility on PS5. Mermaid diagrams may not be rendered by every Markdown reader, so the README also describes its architecture in plain text. The project has not undertaken a formal accessibility audit.

The documentation is maintained by repository contributors. Feedback can be filed using the issue tracker; there is no guaranteed response time.
