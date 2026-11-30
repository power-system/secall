# secall-cli

Human-side command surface. This crate is allowed to print to stdout because
it is NOT the MCP stdio server; `secall-mcp` keeps the `print_stdout` deny lint.

Values enter through `--stdin` or `--generate` only. Never pass a secret as a
command-line argument (argv is visible in process listings and shell history).

```sh
printf '%s' "$DEEPSEEK_API_KEY" | secall add DEEPSEEK_PROD_KEY \
  --host api.deepseek.com --method POST --path /chat/ --action bearer --stdin
secall list
secall mcp
```
