# Publication review workflow

1. Select the single draft you intend to publish. Do not copy confidential content into public issue trackers, hosted demos, or feedback forms.
2. Run the local CLI with --architecture-cues. A browser exercise is also available for cue review; it does not check credential shapes.
3. Inspect the flagged lines in the original document. Determine if each detail is already public, required for understanding, or unnecessarily specific. Consider other documents already released.
4. Edit your own draft if necessary; the tool never rewrites it. Re-run the scan.
5. Have an authorized human review the actual publication candidate, including attachments, links, screenshots, metadata, source comments and other context outside the scanner's scope.

## Public cue categories

| Cue | Review question |
|---|---|
| Component | Does naming this component reveal more than intended? |
| Dependency | Is the product or version necessary to disclose? |
| Deployment | Does the deployment detail belong in this publication? |
| Authority | Does the detail reveal a decision boundary or exception? |
| Implementation | Is the implementation detail essential to the public explanation? |
| Operations | Should these operating constraints be public? |

The list is narrow, literal, case-insensitive and deliberately conservative about claims. Generic language may match, and relevant details can be expressed in many ways that do not match. The tool does not infer a hidden architecture, determine ownership or sensitivity, or authorize publication.

## Feedback

Use synthetic examples and describe the observed behavior, expected behavior, tool version, and operating system. Never include your real draft, secrets, customer information, private paths or unredacted reports in a public issue.
