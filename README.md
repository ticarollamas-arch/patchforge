# PatchForge (MVP)

CLI local, Python 3.10+, **só stdlib**, sem rede e sem APIs de terceiros. Audita um recorte de repo
open-source (pasta ou `.zip`) e gera `report.json` (validado contra `patchforge/schemas/report.schema.json`)
+ `report.md` com evidência Source→Caminho→Sink. É **rascunho para revisão humana**, não veredito.

```bash
python3 -m patchforge scan ./kubernetes/pkg/kubelet --max-files 50 --out report.json --out-md report.md
python3 -m patchforge scan pacote.zip --runtime vercel          # tetos: 50 arquivos, 10 MB, 8 s, cache em memória
python3 -m unittest discover -s tests -v                          # 16 testes
```

Flags: `--scope`, `--max-files 50`, `--max-bytes 10485760`, `--runtime local|vercel`, `--cache on|off`,
`--ai-send off` (`on` = exit 2: não existe no MVP), `--depth 5`, `--timeout 300`, `--fixture`, `--out`, `--out-md`.
Exit codes: `0` ok · `1` recusa auditável (relatório é escrito mesmo assim) · `2` uso inválido.

## O que `confirmado` significa (e o que não significa)
Cadeia **sintática** de atribuições (regex, dentro de UMA função) da fonte até o argumento do sink.
Não analisa sanitização, tipos, nem fluxo entre funções (`sanitizacao_nao_analisada` sempre vem em `gaps`).
`inconclusivo` = origem não provada · `recusado` = argumento constante ou âncora que não bate com o disco.
Toda âncora (arquivo+linha+símbolo) é reaberta do disco e conferida antes de sair no relatório.

## Decisões que o prompt deixava abertas
- Repo inteiro: pasta com `.git` na raiz e sem `--scope` → exit 2.
- Segredos: bloqueados por **nome** (`.env`, `*.pem`, `*.key`, `id_rsa*`, `credentials*`, `*.token`, `secrets.*`, …) e
  nunca abertos (nem para hash). Valores parecidos com chave são redigidos (`<REDACTED>`) e a saída é abortada se vazar.
- `input_hash`: zip = sha256 do arquivo (`sha256sum` bate); pasta = sha256 de `caminho\0sha256` dos arquivos não-ruído.
- Critério 7 aplicado literalmente: `truncados_teto>0` ou `bloqueados_segredo>0` ⇒ `refusal` + exit 1 (fluxos parciais continuam no JSON).
- `patch_draft.diff` = só um marcador `PATCHFORGE-REVIEW` no ponto do sink. Nenhuma correção é inventada.

## NÃO CONFIRMADO
Tetos da Vercel (4,5 MB / 10 s) são estimativas; `api/index.py` (handler Vercel) **não** foi escrito.
Nenhum teste rodou contra o Kubernetes real (sem rede neste ambiente): só fixtures e a stdlib do Python como smoke test.
