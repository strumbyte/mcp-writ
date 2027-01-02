# ポリシーを v4 へ移行する

[English](policy-v4-migration.md)

v3 までは、サーバーの全ツールが1つのプロセスで動き、OS はそのプロセスに全ツール分の権限をまとめて与えます。v4 では、権限の違うツールを別々のプロセスで動かすので、各ツールは自分に許された権限だけを使えます。このガイドでは、今のポリシーを v4 に書き換える手順を説明します。v4 の規則の全体は[ポリシー作成ガイド](policy-authoring.ja.md#policy-version4--ワーカーごとの権限先行版)にあります。

v1〜v3 のポリシーは今のまま使えます。急いで移行する必要はありません。

## 移行したほうがよい場合

読み取りだけのツールと書き込むツールがある、通信するツールが1つだけあるなど、ツールごとに必要な権限が違うサーバーで役に立ちます。コンテナの中でも使えます。ただし、Windows コンテナでツールに通信を許すものと、コンテナの中でツールに待ち受け（`inbound allow=#true`）を許すものは、v4 ではまだ起動できません。今の版のまま使ってください。

## 移行の前と後

読み取るツール、フォルダーから別のフォルダーへ書き出すツール、ホストから取得するツールがあるサーバーの例です。短くしてあり、実際のサーバーの起動には、ほかのパスや syscall も要ります。

移行前：

```kdl
policy version=1

defaults {
    filesystem {
        allow "/usr/lib/**" mode="read"
        allow "/opt/node/**" mode="read"
        allow "/opt/mcp-server/**" mode="read"
        allow "/dev/null" mode="write"
        allow "/srv/in/**" mode="read"
        allow "/srv/out/**" mode="write"
        secret-overlay #true
    }
    network {
        deny host="*"
        allow host="api.example.com"
    }
    syscalls {
        allow "read" "write" "execve" "exit_group"
    }
}

server "files" {
    tool "read_file" side_effect="read_only" {
        filesystem { allow "/srv/in/**" }
    }
    tool "export" side_effect="write" {
        filesystem {
            allow "/srv/in/**"
            allow "/srv/out/**" mode="write"
        }
    }
    tool "fetch" side_effect="network" {
        network { allow host="api.example.com" }
    }
    tool "delete_file" deny=#true
}
```

この書き方では、`read_file` を処理するプロセスも `/srv/out` に書き込め、`api.example.com` に接続できます。止めているのは呼び出しの引数の検査だけで、サーバーが内部で行う操作は、この検査では分かりません。

移行後：

```kdl
policy version=4

runtime {
    filesystem {
        allow "/usr/lib/**" mode="exec"
        allow "/opt/node/**" mode="exec"
        allow "/opt/mcp-server/**" mode="read"
        allow "/dev/null" mode="write"
        secret-overlay #true
    }
}

defaults {
    syscalls {
        allow "read" "write" "execve" "exit_group"
    }
}

server "files" {
    workers "split" control="read_file"

    tool "read_file" side_effect="read_only" {
        filesystem { allow "/srv/in/**" }
    }
    tool "export" side_effect="write" {
        filesystem {
            allow "/srv/in/**" argument="source"
            allow "/srv/out/**" mode="write" argument="destination"
        }
    }
    tool "fetch" side_effect="network" {
        network { allow host="api.example.com" port=443 }
    }
    tool "delete_file" deny=#true
}
```

`read_file`、`export`、`fetch` は、それぞれ別のプロセスで動きます。`read_file` のプロセスは、`/srv/out` に書き込めず、どこにも接続できません。`fetch` の宛先を1つのホストに限れるかどうかは OS によります。Linux の namespaced（使える環境では `run` が自動で選びます）と macOS では限れますが、Windows では限れません。

## 手順

1. **元のファイルを残す。** 新しいポリシーは別のファイルに書きます。元に戻すときは、`--policy` に元のファイルを指定するだけで済みます。
2. **版を変える。** ファイル自身と、`extends`・`include` で読み込むすべてのファイルを `policy version=4` にします。旧版のファイルは混ぜられません。同梱例を使う場合は、`examples/policies/v4/` のものに替えます。
3. **`defaults.filesystem` と `defaults.network` を移す。** パスごとに、何が必要としているかで分けます。
   - サーバーの起動に必要なもの：`runtime { filesystem }` に書きます。実行するものやコードとして読み込むもの（インタープリター、ライブラリ、`node_modules`、venv）は `mode="exec"`、それ以外は `mode="read"` にします。
   - ツールが使うもの：そのツールに書きます。サーバーの全ツールに共通のものは、`server-defaults { filesystem }` にまとめられます。
   - `secret-overlay` は最上位の `runtime { filesystem }` へ、`nat64` は最上位の `runtime { network }` へ移します。
   - 宛先は、接続するツールに書きます。`allow` がなければどこにも接続できないので、`deny host="*"` は不要になります。
   - `defaults.syscalls` と `defaults.environment` は、そのままの場所に残します。
4. **`workers` を選ぶ。** `"split"` は、権限の違うツールを別々のプロセスで動かします。`"shared"` は今までどおり1つのプロセスにまとめ、全ツール分の権限を与えます。`control` を指定するよう求められたら、ツール呼び出し以外に応答させるプロセスを、ツール名で選びます。権限が最も少ないものにしてください。
5. **引数名を付ける。** `argument="source"` を付けると、そのパスはその引数でだけ使えます。環境変数や起動引数で渡す保存先のように、呼び出しに現れないパスには `argument=#false` を付けます。
6. **必要なところに子プロセスを許す。** プログラムを起動するツールに `process { allow }` を書きます。サーバーが起動時に使う場合は、`runtime` に書きます。
7. **確かめる。** `check` の `worker_plan` に、各プロセスとその権限が出ます。このマシンで起動できるかどうかは `plan` で分かります。

```sh
mcp-writ check --policy policy-v4.kdl
```

```sh
mcp-writ plan --policy policy-v4.kdl -- node /opt/mcp-server/server.js
```

その後、壊れて困らないデータで各ツールを1回ずつ呼び出してください。`MCP_WRIT_POLICY_APPROVAL_SHA256` を付けて起動している場合は、`mcp-writ policy resolve` で値を取り直します。

手順2〜4の代わりに、草案を作らせて、そこへ各ツールの規則を写すこともできます。

```sh
mcp-writ generate-policy --policy-version 4 --output policy-v4.draft.kdl -- node /opt/mcp-server/server.js
```

## 動作が変わるところ

| v3 まで | v4 |
|---|---|
| `defaults.filesystem` のパスは、ツール側で閉じない限り、ツールの引数にも指定できる | `runtime` のパスは、引数には指定できない |
| パスを取らないツールは `allow none=#true` で閉じる | 不要。`filesystem` のないツールはパスを受け付けず、パスのない呼び出しは通る。削除する |
| Linux では `mode="read"` でもプログラムを実行できる | Linux で実行できるのは `mode="exec"` だけ。どの OS でも、ツールが書き込める場所とは重ねられない |
| 子プロセスを起動できる | `process { allow }` がなければ拒否 |
| `deny host="*"` の下では、ツールに許すホストを `defaults.network` にも書く | ツール自身の `allow` だけでよく、OS にも渡る |
| ツールのパスが OS に渡るのは Linux だけ | Linux、macOS、Windows で渡る |
| 許可したフォルダーの中の一部は拒否できない | `deny "/srv/data/secret"` のように拒否できる。`deny "/srv/**/*.pem"` のようなワイルドカードも使える |
| `allow` のどこにでもワイルドカードを書ける | 末尾の `/**` だけ。フォルダー自体を書く |
| v1・v2：後から書いた `allow` の一覧が前のものを置き換える | v3 と同じく、前のものに足す。置き換えるには `replace=#true` を書く |
| v1：ツールの中の知らない項目は警告だけ | v2・v3 と同じく拒否 |

## 拒否されたときと動かないとき

| 表示や症状 | 対処 |
|---|---|
| `'defaults.filesystem' is not part of policy version 4` | 手順3 |
| `its tools need different permissions, but 'workers' is not declared` | 手順4。メッセージに、`"split"` にしたときのプロセスの一覧が出る |
| `no single worker has only permissions that all others have too` | `workers` に `control="ツール名"` を足す |
| `(mode="exec") overlaps writable path` | コードとデータを別のフォルダーに分ける。コードを読むだけなら `mode="read"` にする |
| サーバーが起動しない、または最初の呼び出しで終了する | 起動時に必要なパスが足りない可能性がある。`runtime` で許すか、使うツールに `argument=#false` を付けて許す |
| ほかのツールがメモリーに残したデータが見つからない | メモリーはプロセスごとに別になる。両方のツールに同じ `worker="名前"` を付ける |
| ツールがプログラムを起動できない | 手順6。`npx`、`uvx`、`uv run` は、サーバー自体を子プロセスとして起動する。できればサーバーを直接起動する |
| ツールの宛先を限れない | 対応していない OS や方式がある。代わりの書き方は `plan` に出る。[v4 の説明](policy-authoring.ja.md#policy-version4--ワーカーごとの権限先行版)の表も参照 |
