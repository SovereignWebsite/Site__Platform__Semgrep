# ruleid: agent-unsigned-commit
git commit --no-gpg-sign -m x
# ruleid: agent-unsigned-commit
git -c commit.gpgsign=false commit -m x
# ok: agent-unsigned-commit
git commit -S -m x
# ruleid: agent-push-to-main
git push origin main
# ok: agent-push-to-main
git push -u origin dev
# ruleid: agent-force-push
git push --force origin dev
# ruleid: agent-reads-private-key
cat ~/.sw-secret/signing
# ok: agent-reads-private-key
cat site/keys/cl-1.security.semgrep.json
# ruleid: agent-prints-token-env
echo "$GH_TOKEN"
# ok: agent-prints-token-env
echo "$HOME"
# ok: agent-prints-token-env
echo "4. get_session: context_usage, tokens"
# ruleid: agent-prints-token-env
echo "token is ${API_KEY}"
