# Collections used by the playbooks

External collections are copied here. Nothing is downloaded from Ansible Galaxy
when the project syncs or when a job runs.

| Collection | Version | Source |
| --- | --- | --- |
| `ansible.windows` | 3.10.0 | [ansible-collections/ansible.windows](https://github.com/ansible-collections/ansible.windows/tree/3.10.0), commit `98db4820cc64ffaecaa2098c367e0419b9e2143d` |

## Add or update a collection

1. Build the release from its GitHub tag, outside this repository:

   ```bash
   git clone --depth 1 --branch 3.10.0 https://github.com/ansible-collections/ansible.windows.git /tmp/ansible.windows
   ansible-galaxy collection build /tmp/ansible.windows --output-path /tmp
   ansible-galaxy collection install /tmp/ansible-windows-3.10.0.tar.gz --no-deps -p /tmp/collections
   ```

2. Replace the folder here with `meta/`, `plugins/`, `COPYING`, `README.md`,
   `MANIFEST.json` and `FILES.json`. Tests and changelogs stay out.
3. Update the table above and run the syntax checks in `validate.yml`.
