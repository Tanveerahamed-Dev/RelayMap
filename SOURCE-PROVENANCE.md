# RelayMap | Offline evidence pilot

This branch previews work after the public baseline
`71cf143df68963c23a7084b30a240b8b62837b25`. The package version remains
**0.37.0**. Identify this pilot by its commit, not the version string. It is
not a 0.38 release, installer, or production qualification.

## What to try

1. Run the [offline lab](docs/evidence-lab.md) with the fictional network.
   Check which results came from the current run and which were inherited.
2. Trace a [saved topology observation](docs/saved-topology-evidence.md)
   to the original neighbor evidence. A modeled connection does not prove
   physical cabling or live reachability.
3. Try a [saved migration worksheet](docs/saved-migration-worksheet.md).
   Reopen it with the [migration project guide](docs/migration-project.md).
   Keep trusted digests separately so that you can check the reopened result.

## Boundaries

Only use your own authorized inputs. Saved projects can include sensitive
device replies. Do not post captures, credentials, project files, or real
network details in this public repository, including issues or pull requests.
The sample workflows do not qualify physical devices, native Windows behavior,
enterprise scale, or parity with another product.

This source preview omits screenshots, build outputs and automated workflow
configuration. It includes synthetic examples and adapted public examples.
See the [APIC attribution](examples/apic/README.md) and
[third-party notices](third_party). The command source index records references
and digests, not an appliance. Third-party notices apply to the materials they
identify; they do not grant a project-wide license.
