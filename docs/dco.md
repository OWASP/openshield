# Developer Certificate of Origin

OpenShield uses the [Developer Certificate of Origin 1.1](https://developercertificate.org/)
as its contribution authorization mechanism. A `Signed-off-by` trailer states
that the contributor is legally entitled to submit the work under the project's
license and agrees to the DCO certification.

Add the trailer automatically when committing:

```bash
git commit -s -m "feat: describe the change"
```

The name and email in the trailer should identify the contributor and should
match the commit author unless a documented contribution workflow requires a
different authorized signer. Every non-merge commit introduced by a pull
request is checked; a sign-off only in the pull request description is
insufficient.

DCO enforcement began with commit
`1d9469e162fce788bca839cfaf8a3e66ca35cf9b` (PR #208). Commits already
reachable from that baseline—or recorded before it—are exempt, so release pull
requests and still-open legacy branches do not retroactively reject work created
before the policy. New commits remain subject to DCO even when they are added to
a branch created before the baseline.

Merge commits (e.g. from running `git merge origin/dev` to bring your branch
up to date) are exempt — they carry Git's own default message, not your
authorship, so there is nothing for you to sign off on. Only commits you
authored yourself need the trailer.

To repair the latest local commit before review:

```bash
git commit --amend --signoff --no-edit
git push --force-with-lease
```

For multiple commits, use an interactive rebase and add a sign-off to each
commit. Do not add another person's sign-off without their authorization.

## Preserving sign-offs when merging

Prefer a merge commit to retain the original signed-off commits. If you squash,
edit the squash message before merging. Preserve the exact `Signed-off-by`
trailers from the signed source commits for every contributor whose work
the squash contains. Verify the final commit message includes those trailers.
If conflict resolution introduces new work, the person who made those changes
must also sign off. Use a merge commit if you cannot preserve the certifications
in the squash message.

## Historical squash certification

The checker binds three historical squash commits to the exact signed source
heads of PRs #321, #347, and #362. It requires a clean replay onto the landed
commit's parent, an exact match with the landed tree, and an author-matching
sign-off on every source commit outside the landed parent's history.
Missing objects, replay conflicts, tree differences, and missing or mismatched
source sign-offs fail the check.

Any change to these mappings requires independent maintainer review of the
official PR's source head, contributor identities, source trailers, and tree
replay. Use the merge procedure above for future contributions.
