# Accessibility in Rspamd Mammoth

The project provides command-line output, JSON responses, examples and
documentation for people administering Rspamd. The aim is to make the
important information usable in plain text and with a screen reader.

## Current limitations and alternatives

Wide tables and the text diagram in the README can be difficult to read
on narrow screens. In brief, the Rspamd filter sends a request to the
sidecar and uses its response when assigning mail symbols. Reading the
JSON response one field per line may be easier than scanning a wide table.
The mail client and the Rspamd web interface are separate projects.

## Report a barrier

[Open an issue](https://github.com/ressl/rspamd-mammoth/issues/new/choose)
or email [Robert Ressl](mailto:rr@ressl.ch) with the subject
`Rspamd Mammoth accessibility`. English and German are welcome.
Describe which task was difficult, where you got stuck and what would help.
Details about your environment or assistive technology are optional.
Please omit personal data and private material. No diagnosis or screenshot
is needed.

## Reviewing a change

Pair technical diagrams with a text explanation. Check examples in a
narrow terminal and avoid relying on colour alone for status information.
This guidance is not a claim of formal accessibility conformance.
