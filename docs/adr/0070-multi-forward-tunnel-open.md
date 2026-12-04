# ADR-0070: 한 `qsh tunnel open`이 forward 여러 개를 한 연결에 싣는다

날짜: 2026-12-03
상태: 승인됨 (2026-12-03, Dave 결정. M29 범위, `docs/ROADMAP.md` §7)

개정 관계: ADR-0019의 "`--dynamic`은 호출 하나에 listener 하나"와 `docs/CLI.md` §6.9의 "`--local`/`--remote`/`--dynamic` 중 하나만 고르는 상호 배타 그룹" 규칙을 고친다. ADR-0023(`--supervise`), ADR-0018(터널 수명은 connection에 결합)은 forward 하나짜리 호출에서 그대로 유효하고, 이 ADR은 그 규칙이 forward 여럿에 어떻게 퍼지는지만 정한다. wire와 capability는 건드리지 않는다.

## 맥락

`qsh tunnel open`은 `--local`, `--remote`, `--dynamic` 중 정확히 하나를 받고, 호출마다 peer에 QUIC(iroh) 연결을 새로 맺는다(`docs/CLI.md` §6.9). 한 peer에 forward가 여럿 필요한 장비는 holder 프로세스를 forward 수만큼 띄운다.

현장 기록(Office 장비). macOS 노트북 `office`가 회사 VPN 뒤에서 허브 peer 하나로 holder 넷을 launchd 한 job 아래에 돌린다. `-D` SOCKS 하나, `-R` 하나, `-L` 둘이고 전부 `--supervise`다. 이 구성이 낳는 비용은 연결 수에 비례한다.

- **연결 넷, relay 홈 링크 넷.** 클라이언트 endpoint는 endpoint마다 임의 iroh 키로 열린다(`docs/design/protocol.md` §22.8). 그래서 holder마다 relay 홈 연결이 따로 서고, 각각이 직결로 올라간 뒤에도 relay 경로를 백업으로 쥐고 iroh 5초 keepalive를 보낸다(endpoint당 대략 분당 3 KB).
- **경로 승격 경쟁 넷.** 직결 후보 교환과 승격이 연결마다 따로 돈다. 넷 중 일부만 직결에 오르고 나머지는 relay에 남는 일이 가능하다(ADR-0069의 client 매핑도 endpoint마다 요청된다).
- **재연결 폭풍 넷.** 절전 복귀 때 `--supervise`(ADR-0023)의 wake 감지가 넷에서 동시에 터지고, 각 holder가 route를 다시 돌아 dial한다(ADR-0054 결정 18). 허브 쪽에서는 같은 principal의 동시 handshake 넷이다.
- **감시 넷.** 경로 감시(`[recovery]`, ADR-0021)도 연결마다 probe를 보낸다.

프로토콜은 이미 한 연결에 forward 여럿을 싣는다. 대화형 `qsh [user@]host -L … -R … -D …`는 세션 하나에 listener 여럿을 반복해서 열 수 있고(`docs/CLI.md` §6.9 `-D` 절), `TCP_CONNECT` 스트림과 `RemoteForwardOpen`은 연결 하나 위의 독립 요청이다(`docs/design/protocol.md` §9, §16). 막힌 곳은 standalone form의 CLI 문법과 `Ops::tunnel_open_and_hold`·`tunnel_dynamic_and_hold`가 forward 하나당 연결 하나를 가정하는 점이다.

목표: (holder 프로세스, peer) 쌍마다 연결 하나가 forward 전부를 싣는다. 그러면 경로 승격, keepalive, 재연결이 한 번만 일어난다.

이 ADR은 `docs/ROADMAP.md`가 닫았다고 적은 어느 범위도 다시 열지 않는다. 열린 요구는 현장 보고 하나다.

## 결정

### 1. CLI 문법

1. `--local`(`-L`), `--remote`(`-R`), `--dynamic`(`-D`)를 각각 반복할 수 있고 서로 섞을 수 있다(ssh와 같은 모양).

   ```bash
   qsh tunnel open hub --supervise 600000 \
       -D 1080 -R 9000:localhost:9000 \
       -L 8080:localhost:3000 -L 5432:db.internal:5432 --json
   ```

2. 각 값의 문법은 지금과 같다. `-L`·`-R`은 `[bind:]listen_port:host:host_port`(`qsh_proto::wire::parse_forward_spec`), `-D`는 `[bind:]listen_port`다. 파서는 바뀌지 않는다.
3. **forward가 정확히 하나면 지금의 경로다.** 같은 요청, 같은 봉투(`tunnel.open` 또는 `tunnel.dynamic`), 같은 stderr 줄, 같은 exit code다. 바이트 단위로 같아야 하고 기존 fixture가 그 증거다. 새 경로는 forward가 둘 이상일 때만 탄다. `-L` 둘, `-L`+`-D` 같은 조합이 모두 그렇다.
4. 상호 배타 그룹은 "하나 이상 필요"로 바뀐다. 셋 다 없으면 지금처럼 clap 단계 사용법 오류다. `--dynamic`을 두 번 주면 거절하던 `INVALID_ARGUMENT`("one listener per `tunnel open`")는 forward가 둘 이상일 때 더는 나오지 않는다.
5. **상한은 호출당 forward 32개**다. 넘으면 연결 전에 `INVALID_ARGUMENT`다. 숫자는 holder 하나가 쥘 listener 수를 유계로 두려는 값이고 근거 있는 측정치는 아니다. 구현 때 `docs/design/architecture.md`에 상수로 적고 값만 바꾸는 것은 additive다.
6. **같은 listener 주소 중복은 연결 전에 `INVALID_ARGUMENT`다.** 대상은 `-L`과 `-D`의 `bind:listen_port`가 같은 경우, 그리고 `-R`끼리 `bind:listen_port`가 같은 경우다(`listen_port = 0`은 서로 다른 ephemeral이라 제외). `-L`과 `-R`은 다른 머신에서 열리므로 충돌이 아니다. `details`에 두 spec의 0 기준 위치를 싣는다.
7. **검증은 연결 전에 전부 한다.** 순서는 지금과 같다. spec 모양과 loopback 검사(모든 forward), 개수와 중복, `--supervise`·`--accept-hold` 범위와 조합, 그 다음 route 해석과 연결, capability 검사, listener bind다. 어느 하나가 어긋나면 아무것도 열리지 않는다.
8. **`--supervise <ms>`는 호출 전체에 하나다.** 값은 연결이 끊겨 있던 총 시간의 예산이고 forward마다 따로 세지 않는다. 한 연결이므로 backoff, wake 감지, 경로 감시가 한 번씩 돈다(ADR-0023, ADR-0035 결정 15, ADR-0042). `--accept-hold <ms>`도 호출 전체의 값이며 붙드는 상한 64개는 forward마다 적용한다(ADR-0023 결정 13). `-R`만으로 이루어진 호출에 `--accept-hold`를 주면 지금처럼 `INVALID_ARGUMENT`이고, `-L`/`-D`가 하나라도 섞이면 그 forward들에만 효과가 있다. `--wait`는 지금처럼 `-D`와 함께 못 쓴다. 즉 `-D`가 하나라도 섞이면 `INVALID_ARGUMENT`다. 이 조합은 `--wait`가 v0.9.0부터 무효과인 것(ADR-0068)과 별개로 문법 규칙을 그대로 둔다.
9. **config 파일에 정의된 터널은 없다.** `config.toml`에는 터널 정의 키가 없고 이 ADR이 만들지 않는다. launchd/systemd 유닛의 인자가 정의의 자리다. 파일 정의 터널은 별도 ADR의 몫이다.
10. **대화형 form은 건드리지 않는다.** 대화형 `-L`/`-R`/`-D`는 이미 반복 가능하다. `qsh service`가 만드는 유닛(§6.18)에는 tunnel holder가 없으므로 영향이 없다.

### 2. JSON 계약 (`qsh.cli/v1`, additive-only)

forward가 둘 이상일 때만 새 op `tunnel.open_many`의 봉투를 쓴다. 기존 `tunnel.open`·`tunnel.dynamic`의 `data` 모양은 바뀌지 않는다.

```json
{
  "ok": true,
  "op": "tunnel.open_many",
  "data": {
    "host": "hub",
    "supervised": true,
    "forwards": [
      {"index": 0, "ok": true, "tunnel_id": "01K0A", "mode": "dynamic",
       "bind": "127.0.0.1:1080", "actual_port": 1080,
       "protocol": "socks5", "dial_policy": "deny_host_local"},
      {"index": 1, "ok": true, "tunnel_id": "01K0B", "mode": "remote",
       "bind": "127.0.0.1:9000", "forward_to": "localhost:9000", "actual_port": 9000},
      {"index": 2, "ok": true, "tunnel_id": "01K0C", "mode": "local",
       "bind": "127.0.0.1:8080", "forward_to": "localhost:3000", "actual_port": 8080},
      {"index": 3, "ok": false,
       "error": {"code": "CONNECTION_FAILED", "message": "…", "retryable": false}}
    ]
  }
}
```

1. `forwards[i]`는 명령줄에 준 순서(`index`, 0부터)대로이고, `ok: true`인 원소는 `Tunnel` 또는 `DynamicTunnel`의 필드를 그대로 싣는다(`mode`에 따라). `host`는 봉투 위로 올린다. 원소의 `host` 필드는 두지 않는다. `ok: false`인 원소는 `index`와 `error`(`ErrorCode` enum의 값만, 새 문자열을 만들지 않는다)를 싣고 `tunnel_id`가 없다.
2. stdout에는 지금처럼 봉투 한 줄만 나가고 그 뒤로 hold한다(§6.9). jsonl 이벤트는 새로 만들지 않는다. 연결별 결과와 이후의 forward별 사건은 stderr의 진단 줄로만 나간다(§2.2).
3. **부분 성공 정책.** 기본은 전부-아니면-전무다. 처음 open에서 forward 하나라도 실패하면 이미 연 것을 모두 닫고(listener는 close, `-R`은 `RemoteForwardClose`) 최상위 오류 봉투와 exit `255`로 끝난다. 오류 `code`는 실패한 forward의 것이고 `details.forward_index`가 위치를 가리킨다. 이유는 둘이다. 첫째, 최초 open은 감독하지 않는다는 ADR-0023의 규칙이 그대로 이어지고, 부분 기동 상태를 launchd가 "성공"으로 보고 방치하는 일을 막는다. 둘째, 자동화는 오류 봉투 하나만 처리하면 된다.
4. **`--allow-partial`을 주면** 실패한 forward를 `ok: false` 원소로 보고하고 나머지를 유지한다. 열린 것이 하나 이상이면 exit `0`, 하나도 없으면 전무 정책과 같은 오류 봉투다. 이 플래그는 forward 둘 이상인 호출에서만 의미가 있고 하나짜리 호출에서는 무시한다(`INVALID_ARGUMENT`로 거절하지 않는다. 스크립트가 forward 수와 무관하게 같은 인자를 쓸 수 있게 하려는 것이다). 새 optional 플래그라 additive다.
5. **스키마.** `qsh schema --json`과 `schemars` 산출에 `TunnelOpenMany`와 `ForwardResult`(원소 합집합)가 더해진다. `op` 어휘는 열린 문자열이다(§10). `capabilities.json`의 값-보유 golden은 `tunnel.open_many`가 op 목록에 들어가므로 `QSH_UPDATE_FIXTURES=1`로 재생성하고 contract 변경의 무게로 diff를 리뷰한다.
6. **추가할 fixture(append-only, 기존 fixture는 수정하지 않는다).** `tunnel.open_many.json`(성공, 모드 혼합), `tunnel.open_many.partial.json`(`--allow-partial`로 한 원소가 `ok: false`), `error.INVALID_ARGUMENT.tunnel_open_many_duplicate_bind.json`, `error.CONNECTION_FAILED.tunnel_open_many_all_or_nothing.json`(`details.forward_index`)이다. 넷 모두 `REQUIRED_FIXTURES`에 등록한다. 기존 `tunnel.open.json`·`tunnel.dynamic.json`·`error.INVALID_ARGUMENT.dynamic_bind.json`은 forward 하나짜리 호출이 같은 바이트를 낸다는 증거로 그대로 남는다.
7. `tunnel.list`/`tunnel.close`는 v0.9.0부터 항상 빈 목록·`closed: false`이고(ADR-0068) 이 ADR이 바꾸지 않는다. 닫는 길은 holder 프로세스를 끝내는 것뿐이다.

### 3. 실패 의미론

1. **최초 listener bind 실패.** 결정 2의 부분 성공 정책을 따른다. 기본은 전체 취소이고 `--allow-partial`이면 나머지가 유지된다. 어느 쪽이든 실패한 forward의 오류는 그 forward가 단독으로 열렸을 때와 같은 `ErrorCode`다(포트 사용 중은 `CONNECTION_FAILED` 등 지금의 매핑 그대로).
2. **`-R`이 ACL이나 policy로 거절됨.** `PERMISSION_DENIED`(`forward.remote` 없음), `INVALID_ARGUMENT`(non-loopback bind)는 그 forward만의 실패이고 위 정책을 따른다. `-D`는 open 시점에 ACL이 없고 연결마다 `forward.local`로 인가한다는 규칙이 그대로다(§6.9). capability 검사(`dial-filter.v1` 없음 → `UNSUPPORTED`)는 `-D`가 하나라도 있는 호출에서 listener bind 전에 호출 전체의 실패다. 근거는 peer 하나의 capability는 forward마다 다르지 않기 때문이다.
3. **연결 유실.** forward 전부가 한 연결에 얹혀 있으므로 같이 멈추고 같이 재개한다. supervised면 supervisor 하나가 재dial하고 새 carrier가 서면 `-L`/`-D`는 listener가 그대로 있고 `tunnel_id`도 같다. `-R`은 forward마다 close-then-open으로 재발행한다(ADR-0023). 재발행은 forward마다 peer 정책을 처음 open과 똑같이 거친다. 재발행 순서는 명령줄 순서이고 서로를 기다리지 않는다. 예산이 다하면 호출 전체가 끝난다.
4. **재발행 중 한 `-R`만 거절·실패.** 포트를 되찾지 못하거나 정책이 거부하면 그 forward만 끝난다. 나머지는 계속 돌고 holder는 남은 forward가 하나라도 있는 동안 산다. 끝난 forward는 stderr 수명 줄 `tunnel_ended`로 알린다. 남은 forward가 없으면 마지막으로 끝난 forward의 코드로 exit한다. forward 하나짜리 호출에서 이 규칙은 ADR-0023과 같은 결과다.
5. **진단 줄.** `qsh::tunnel::supervise`와 `qsh::lifecycle`의 줄은 forward마다 하나씩 낸다. `tunnel_id`가 줄의 필수 키이기 때문이다. 연결 사건(`lost`, `retry`, `wake`)은 같은 `at`을 가진 줄이 forward 수만큼 나온다. 줄 수가 늘어나는 것이 단점이고, 줄에 `forward_index`(optional, 새 키)를 더해 묶을 수 있게 한다. 이 두 target은 `qsh.cli/v1` 밖의 열린 어휘다(§6.14).
6. **forward별 통계.** open과 hold 중 통계는 새로 노출하지 않는다. 연결 수·바이트 같은 값은 지금도 holder가 보고하지 않는다. 필요가 생기면 별도 ADR에서 stderr 진단 줄의 optional 키로 더한다.
7. **신호.** SIGINT/SIGTERM은 forward 전체를 닫고 `shutting_down`(`process: tunnel`) 한 줄과 함께 끝난다. `-R` 등록은 연결 종료와 함께 host에서 사라진다.

### 4. 인가

1. **인가 지점은 그대로 하나다.** forward마다 따로 요청이 가고 각 요청은 host의 ACL choke point를 지난다. `-R`은 `RemoteForwardOpen`이 listener를 bind하기 전에 `forward.remote`를 평가하고, `-L`과 `-D`는 `TCP_CONNECT` 스트림마다 `forward.local`로 평가한다(§2.5, §6.9). 리소스(listener, 스트림)는 인가가 성공하기 전에 만들지 않는다.
2. **한 forward의 거절이 다른 forward에 권한을 주거나 빼앗지 않는다.** 판정은 요청 단위이고 "이 호출은 이미 인가됐다" 같은 호출 단위 캐시를 두지 않는다. `-R`의 `forward.remote`가 거절돼도 같은 호출의 `-L`은 자기 규칙으로 판정된다. 역으로 `-L`이 허용된다고 `-R`이 통과하지 않는다.
3. **forward마다 audit 레코드가 남는다.** 호출 하나가 레코드 하나가 되지 않는다. audit은 fail-closed이므로 한 forward의 audit 기록이 실패하면 그 forward의 resource는 만들지 않는다(다른 forward에는 영향이 없다).
4. **소유 축은 principal이다.** 같은 연결 위의 여러 `-R`은 모두 그 principal 소유이고, 재연결로 connection이 바뀌어도 소유가 같다(`docs/design/protocol.md` §7). host 쪽 quota(`max_tunnel_streams_per_principal`, `max_tunnel_streams_per_forward`, remote forward listener 수 상한)는 그대로이고 forward 수만큼 listener가 늘 수 있다는 점은 같은 principal의 기존 상한이 막는다. 호출당 32개 상한(결정 1-5)은 client 쪽 방어일 뿐 인가가 아니다.

### 5. 구현 위치와 경계

- 새 로직은 `qsh-core`의 `Ops`에 둔다(예: 여러 forward를 한 연결에 얹는 `tunnel_open_many_and_hold`). `qsh-cli`는 clap과 렌더링만 한다. 기존 `tunnel_open_and_hold`와 `tunnel_dynamic_and_hold`는 forward 하나짜리 호출의 경로로 남고, 공통 부분(연결, supervisor)은 내부에서 공유한다.
- wire, `qsh.wire.v1`, `Hello` capability 목록은 바뀌지 않는다. peer는 클라이언트가 forward 여럿을 한 연결에 얹는지 알 수 없다(구버전 host에도 그대로 동작한다).
- `xtask arch`의 의존 방향과 모듈 금지 규칙은 영향이 없다.

## 근거

- 비용의 근원이 연결 수이므로 forward 수를 연결 수와 분리하는 것이 가장 직접적인 해결이다. relay 홈 링크, 승격 경쟁, wake 후 handshake가 모두 넷에서 하나로 준다.
- wire가 이미 한 연결 위 다중 forward를 지원하므로 바뀌는 곳은 client의 CLI와 `Ops`뿐이다. 호환성 위험이 가장 작은 쪽이다.
- 기본을 전부-아니면-전무로 한 것은 ADR-0023의 "최초 open은 감독하지 않는다"와 맞고, 부분 기동의 조용한 방치를 막는다. 운영에서 한 포트 충돌이 나머지를 막는 것이 불편하다는 요구에는 `--allow-partial`을 준다.
- forward 하나짜리 호출의 바이트가 그대로여서 기존 스크립트와 fixture가 깨지지 않는다.

## 대안

- **`tunnel.open`의 `data`에 `forwards` 배열만 더하기.** 기존 소비자가 `data.tunnel_id`·`data.mode`를 읽는데 다중 호출에서는 그 필드가 의미가 없다. 첫 forward 필드를 최상위에 복사하면 additive이지만 `tunnel_id`가 호출을 대표하는 것처럼 보여 오독을 부른다. 새 op가 소비자에게 모양 변화를 명시한다.
- **`qsh tunnel open`을 `-D`와 `-L`로 합치지 않고 `qsh tunnel group <file>` 같은 설정 파일 형.** 정의가 파일로 옮겨 가 재현성은 늘지만 새 파일 형식, 위치, 검증이 필요하고 launchd 인자로 충분한 현장 요구보다 크다. 후속 ADR 후보로 남긴다.
- **상주 client daemon이 모든 holder를 대신 쥐고 연결을 공유하기.** localctl 데몬은 ADR-0068에서 걷혔고, 프로세스 경계를 넘는 연결 공유는 소유·수명·인가 모델을 다시 짜야 한다. ADR-0018의 "터널 전용 client daemon을 두지 않는다"와 충돌한다.
- **iroh endpoint를 holder 사이에서 공유하기(같은 프로세스 밖에서).** 프로세스 간 공유 핸들이 없어 불가능하다. 같은 프로세스 안 공유가 이 ADR이다.
- **다중 forward의 기본을 부분 성공으로 하기.** 포트 충돌 같은 설정 오류가 로그에만 남고 서비스가 반쯤 떠 있는 상태를 만든다. 기본으로는 기각하고 `--allow-partial`로 선택하게 한다.

## 결과

- **연결이 하나가 된다.** 현장 구성은 holder 넷, 연결 넷, relay 홈 링크 넷에서 holder 하나, 연결 하나, 홈 링크 하나가 된다. keepalive 비용과 승격 경쟁, 재연결 handshake가 forward 수에 비례하지 않는다.
- **한 연결이 모든 forward의 단일 장애점이 된다.** 연결이 죽으면 forward 전부가 같이 멈춘다. 지금은 holder 넷이 독립이라 한 연결의 실패가 다른 셋에 번지지 않는다. supervise 아래에서는 같이 재개하므로 대개 문제가 아니다.
- **대역 간섭.** 한 연결 위에서 forward들이 우선순위 band 0을 나누고 `send_fairness(true)`로 라운드 로빈한다(`docs/design/protocol.md` §12). 무거운 `-L` 전송이 SOCKS 지연에 영향을 줄 수 있으나 holder를 나눴을 때도 같은 NIC를 쓴다. 측정은 구현 뒤 캠페인에 맡긴다.
- **`tunnel_id`와 진단 줄이 늘어난다.** forward마다 하나이고 줄 수가 forward 수에 비례한다(결정 3-5).
- **마이그레이션.** 기존 배포는 아무것도 하지 않아도 된다. forward 하나짜리 호출과 holder 여럿 구성은 그대로 유효하다. 합치려면 launchd/systemd 유닛의 holder들을 한 호출로 합치고 `--supervise` 값 하나를 고른다. 합치기 전후로 바뀌는 것은 `tunnel_id`(합치면 forward마다 새로 발급)와 stdout 봉투의 op 이름뿐이다. 합칠 때 `--allow-partial`을 줄지는 운영자가 정한다. 합친 뒤에도 일부 forward만 따로 두고 싶으면(예: 대역을 격리하고 싶은 `-L`) holder를 둘로 나누면 된다.
- **고칠 문서(구현 때).** `docs/CLI.md` §6.9(문법, 새 op와 봉투, `--allow-partial`)·§6.14(holder 수명의 forward 여럿)·§2(op 목록과 인가 표), `docs/design/architecture.md`의 tunnel·supervise 절, `docs/design/testing.md` L6, `docs/man/`(`cargo xtask man`으로 재생성. 이 ADR 단계에서는 CLI가 바뀌지 않으므로 하지 않는다).

## 마일스톤

2026-12-03 승인과 함께 M29로 배정했다(`docs/ROADMAP.md` §7). 수용 기준은 아래 "구현이 갚아야 할 시험"이고 `PLAN.md` §4가 스텝으로 나눈다.

## 구현이 갚아야 할 시험

계층은 `docs/design/testing.md`를 따른다. 시험 이름은 제안이다.

- **L0.** 파서와 wire가 바뀌지 않았다는 점을 `parse_forward_spec`의 기존 시험이 증명한다. 새 시험은 없다. 호출 수준의 검증(중복, 상한)은 `qsh-core`의 순수 함수로 두어 L2 단위 시험이 맡는다. `tunnel_forward_set_rejects_duplicate_listener_addresses`, `tunnel_forward_set_caps_at_32`.
- **L2.** 부분 성공 정책의 상태 기계(전체 취소 시 이미 연 것을 닫는 순서, `--allow-partial` 보고)를 네트워크 없이 검증한다.
- **L3.** 한 loopback QUIC 연결에서 `-L` 둘과 `-D`와 `-R`이 동시에 서고, 연결 수가 하나임을 단언한다. `many_forwards_share_one_connection`.
- **L4.** chaos proxy로 블랙홀을 걸었다 풀면 forward 전부가 같이 재개되고 재dial은 한 번뿐이다(`a_multi_forward_tunnel_resumes_all_forwards_after_one_blackhole`). `-R` 하나가 재발행에서 거절돼도 나머지는 계속 돈다(`a_refused_remote_reissue_ends_only_that_forward`).
- **L5.** 해당 없음(PTY를 쓰지 않는다).
- **L6.** 결정 2-6의 fixture 넷과 `REQUIRED_FIXTURES` 등록, 스키마 검증, exit-code matrix(human/JSON 양 모드)에 새 시나리오 추가, 전부-아니면-전무와 `--allow-partial`의 exit code, forward 하나짜리 호출의 봉투가 기존 fixture와 같은 바이트라는 회귀 시험, `capabilities.json` 재생성의 diff 리뷰.
- **인가.** `-R` 거절이 같은 호출의 `-L`·`-D` 판정을 바꾸지 않는다(`a_denied_remote_forward_does_not_change_the_other_forwards_decisions`). forward마다 audit 레코드가 하나씩 남는다.
- **수용(CI acceptance).** forward 넷을 한 호출로 띄운 상태에서 PTY echo p95가 예산 안에 있다(기존 `tunnel_echo_under_load`의 다중 forward 판).
- **사람 캠페인.** `office`에서 holder 넷을 하나로 합친 구성이 절전 복귀 뒤 한 번의 재연결로 돌아오는지, relay 홈 링크가 하나인지 확인한다. 결과는 구현 시점에 `docs/campaigns/`에 기록한다.

## 열린 질문

승인(2026-12-03) 때 둘 다 초안대로 두었다. 바꾸려면 개정 이력에 남긴다.

- 호출당 32개 상한은 적당한가. 현장 구성은 넷이다.
- 연결 사건 진단 줄을 forward마다 내는 대신 연결당 한 줄로 합치는 쪽이 낫지 않은가. 줄 모양의 호환을 우선해 forward마다로 정했으나 `forward_index`를 쓰는 소비자가 없으면 합쳐도 된다.

## 개정 이력

- 2026-12-04 "대역 간섭"의 측정이 나왔다. `four_forwards_saturated_pty_echo_p95_under_measured_rtt_plus_10ms`가 CI(4 vCPU)에서 p95 11.1ms와 15.8ms로 예산 10ms를 넘었다. CPU를 4개로 묶은(`taskset -c 0-3`) 재현에서 같은 포화를 forward 하나로 걸면 p95 2.0–6.9ms, 넷으로 걸면 5.5–9.3ms였고 총 flood는 1.0 GB와 1.3 GB로 비슷했다. CPU를 16개와 2개로 바꿔도 순서가 같아(2개에서 5.0–6.3ms) 원인은 CPU 부족이 아니라 스케줄링이다. 우선순위 band는 정상이었고, 문제는 `pump`가 128 KiB마다 양보한 뒤 tokio run queue 맨 뒤로 가는 구조라서 PTY 작업이 기다리는 시간이 바쁜 pump 수에 비례해 늘어난다는 점이었다. 시험 예산은 그대로 두고 `qsh_core::tunnel::splice`의 양보 cap을 바쁜 pump 수에 따라 줄이도록 고쳤다(프로세스 전체 합 256 KiB, pump당 64–128 KiB, `yield_cap_for`). 고친 뒤 같은 재현에서 forward 넷은 p95 4.2–4.6ms다. 결정 본문은 고치지 않았다.
