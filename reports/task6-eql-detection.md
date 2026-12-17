# EQL Security Detection Report

Author: Tariq Hussain

## Detection results

| Detection | Matches |
|---|---:|
| Original SSH sequence | 1 |
| Enhanced user-correlated sequence | 1 |
| Sudoers audit activity | 3 |
| Original validation sequence | 1 |

## Detection logic

The original EQL detection identifies three failed
authentication events followed by one success from
the same source IP within ten minutes.

The enhanced detection additionally correlates the
target username, reducing unrelated-user correlation.

The second detection identifies process-category
events containing the sudoers_change audit key.

## Limitations

The detected activity comes from controlled laboratory
simulations. The sudoers watch detects directory activity,
not necessarily an actual privilege policy change.

An EQL match is not yet a scheduled Detection Engine alert.
Persistent rule creation and alert verification follow
in Tasks 7 and 8.

## Acceptance

- EQL prerequisites: PASS
- Authentication sequence: PASS
- Enhanced sequence: PASS
- Privileged activity detection: PASS
- Original validation: PASS
- Critical parsing errors: 0
