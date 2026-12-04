# ADR-0071: 모든 `qsh tunnel open`이 SIGTERM·SIGINT에 정상 종료한다

날짜: 2026-12-04
상태: 승인됨 (2026-12-04, Dave 결정)

개정 관계: ADR-0023 결정 11의 마지막 문장("기본 모드의 신호 동작은 바꾸지 않는다")과 "supervised 모드에서만 … handler를 둔다"를 고친다. 신호 handler와 정상 종료는 `--supervise` 여부와 상관없이 모든 `tunnel open`에 있다. ADR-0018(터널 수명은 connection에 결합)과 ADR-0023의 나머지 결정, wire, `qsh.cli/v1` 봉투, 인가 choke point는 바뀌지 않는다.

## 맥락

`--supervise` 없는 `qsh tunnel open`은 신호 handler가 없다. SIGTERM을 받으면 기본 disposition으로 죽어 exit `143`이고, 아무것도 보내지 못한다. `-R` holder라면 host는 연결이 끊긴 줄 모른 채 그 `-R` listener를 쥐고 있다가 연결의 idle timeout(`MAX_IDLE_TIMEOUT`, 45초, `crates/qsh-transport/src/endpoint.rs`)에 가서야 `purge_connection`(`crates/qsh-core/src/server/mod.rs`)으로 지운다.

현장 기록. `windows` 허브에서 `-R` holder를 재시작하면 새 holder의 `-R`이 `failed to bind …: os error 10048`(주소 사용 중)로 실패했다. `-R`이 다시 서기까지 53~61초가 걸렸고, 이는 idle timeout 45초에 재시작과 재시도 간격이 더해진 값으로 읽는다(분해는 재지 않았다). 서비스 재시작, 배포, 시스템 종료 때마다 이 창이 열린다. `--supervise`는 이미 정상 종료 경로(`TunnelShutdown`, `TunnelHold::hold_until`, `TunnelHold::close`)가 있어 같은 상황이 생기지 않는다.

정상 종료의 부품은 전부 있다. `TunnelHold::close`는 `-R`에 best-effort `RemoteForwardClose`를 보내고 forward를 놓은 뒤 connection을 닫는다. `Connected::close`는 `CONNECTION_CLOSE`를 내보내고 endpoint가 비워지기를 기다린다(quinn은 `Endpoint::wait_idle`, iroh는 상한 150ms의 `finish`). 빠진 것은 신호를 받아 거기까지 가는 배선뿐이다.

## 결정

1. **모든 `qsh tunnel open`은 SIGINT(Ctrl-C)와 SIGTERM을 정상 종료로 처리한다.** 단일 `-L`/`-R`, `--dynamic`, 둘 이상의 forward(`tunnel.open_many`, ADR-0070)가 모두 그렇고 `--supervise`가 있든 없든 같다. 신호를 받으면 각 forward를 닫고(`-R`은 best-effort `RemoteForwardClose`), connection을 닫아 peer가 `CONNECTION_CLOSE`를 받게 한 뒤 exit `0`으로 끝난다. stderr에는 `qsh tunnel open: shutting down` 한 줄과 `qsh::lifecycle`의 `shutting_down`이 나간다.
2. **Windows는 supervised 경로와 같다.** SIGTERM이 없으므로 Ctrl-C, `CTRL_BREAK`, 콘솔 닫힘·로그오프·종료가 같은 정지 요청이고 콘솔 닫힘은 정리가 끝날 때까지 최대 4초 기다린다.
3. **handler는 봉투를 찍기 전에 건다.** 봉투를 읽고 곧바로 신호를 보내는 호출자가 기본 disposition에 죽지 않게 한다. supervised 경로의 기존 규칙과 같다.
4. **supervised 동작은 그대로다.** 유실 중이든 아니든 감독을 멈추고 listener를 놓고 exit `0`이다. 바뀌는 것은 unsupervised의 신호 처리뿐이다.
5. **`CONNECTION_CLOSE`가 나가는 것은 종료 경로가 보장한다.** `TunnelHold::close`는 `Connected::close`로 끝나고, 거기서 `connection.close`와 endpoint의 대기(quinn은 닫는 기간 전체, iroh는 150ms 상한)가 프로세스 종료 앞에 온다. 대기는 transport·core 계층에 있고 CLI에는 없다. `-R`의 listener 해제는 close 프레임이 아니라 그 앞의 `RemoteForwardClose` 왕복이 먼저 한다.
6. **`qsh-cli`는 신호만 배선한다.** 종료 순서는 `qsh-core`의 `TunnelHold`에 있고(`hold_until`, `close`) CLI의 `TunnelShutdown`은 신호를 future로 바꿔 넘기기만 한다.

## 근거

- 재시작 시 포트가 45~60초 묶이는 것은 운영에서 곧바로 보이는 결함이고, 고치는 데 필요한 경로가 이미 있다.
- `qsh serve`, `qsh listen`, supervised 터널은 모두 SIGTERM에 exit `0`으로 끝난다. unsupervised 터널만 다른 이유는 ADR-0023 때 "기본 모드는 건드리지 않는다"는 범위 제한뿐이었다.
- peer가 `CONNECTION_CLOSE`를 즉시 받으면 `purge_connection`이 그 connection이 연 forward를 모두 정리하므로, `RemoteForwardClose`가 유실돼도 host의 listener 해제가 idle timeout까지 밀리지 않는다.

## 기각한 대안

- **host가 같은 principal의 낡은 `-R` listener를 새 요청으로 교체하기.** 재시작 창을 SIGKILL, 크래시, 정전까지 덮는다. 그러나 이미 서 있는 listener의 소유를 요청 쪽 주장으로 바꾸는 일이라 인가 choke point와 보안 모델(같은 principal의 두 연결 중 누가 진짜인가)을 건드린다. 지금은 기각하고 필요하면 별도 ADR로 연다.
- **client의 `-R` bind 재시도.** 주소 사용 중 거절에 한도 있는 재시도를 두면 SIGKILL 창도 대기로 덮는다. 최대 45초 대기가 되고 최초 open이 멎은 것처럼 보이는 비용이 있다. 뒷받침 장치로 나중에 더할 수 있다. 이 ADR의 범위가 아니다.
- **`--supervise`를 기본으로 하기.** 최초 open 실패 처리, exit code, 봉투 모양이 모두 바뀌는 계약 변경이라 기각한다.

## 결과

- **exit code.** `tunnel open`이 SIGTERM·SIGINT에 받던 `143`·`130`(신호 종료)은 `0`이 된다. 이 신호를 종료 상태로 해석하던 service manager 설정이나 스크립트가 있으면 `0`을 정상 종료로 받는다. 신호 종료가 아닌 모든 exit code(`255` 등)는 그대로다.
- **남는 창.** SIGKILL, 크래시, 정전, 네트워크 단절은 여전히 close를 보내지 못하고 host는 45초 idle timeout까지 listener를 쥔다. 이 경우 재시작한 holder는 `bind` 실패를 본다. 시험 `sigkill_still_leaves_the_host_listener_until_the_idle_timeout`이 이 한계를 못 박는다.
- **정상 종료의 시간 상한.** `RemoteForwardClose` 왕복은 peer가 응답하지 않으면 대기하므로 service manager의 종료 유예(보통 수 초~90초)가 최후의 상한이다. 응답 있는 peer에서는 왕복 하나와 endpoint drain이다.
- **미확인.** Windows host가 `-R` listener를 놓은 직후 같은 주소의 재bind가 즉시 되는지(소켓 상태, `os error 10048`)는 CI가 만들 수 없어 현장 측정이 필요하다. iroh relay 경로에서 close가 150ms 안에 peer에 닿는지, 대용량 전송 중 SIGTERM에서 close 프레임이 혼잡 창에 막히는지도 확인하지 않았다. 후자의 경우 host는 idle timeout으로 돌아간다.
- **고칠 문서.** `docs/CLI.md` §6.14(신호 문단), `docs/design/testing.md`, ADR-0023 개정 이력, `RELEASE-NOTES.md`. help 문구는 바뀌지 않는다.

## 구현이 갚아야 할 시험

- **L5(unix).** `tunnel_shutdown`: 단일 `-R` holder에 SIGTERM이면 exit `0`이고 host의 포트가 곧바로(idle timeout보다 훨씬 이르게) 풀려 같은 `-R`을 다시 열 수 있다(`sigterm_on_an_unsupervised_remote_tunnel_exits_zero_and_frees_the_host_port`). SIGINT도 같다(`sigint_on_…`). `-R` 둘과 `-L`이 섞인 `tunnel.open_many`도 같다(`sigterm_on_an_unsupervised_open_many_…`). `--dynamic`(`sigterm_on_an_unsupervised_dynamic_tunnel_exits_zero`). 대조 시험으로 SIGKILL 뒤에는 host listener가 남는다.
- **기존.** supervised SIGTERM 시험(`tunnel_supervise_cli::supervised_sigterm_during_an_outage_releases_the_listener_and_exits_zero`)과 `socks_curl::port_rebinds_after_the_holder_exits_and_the_new_listener_still_works`는 그대로 통과해야 한다.
- **Windows.** 정지 요청이 콘솔 이벤트라 CI의 test 프로세스가 보낼 수 없다. supervised 경로와 같은 handler를 쓰므로 현장 확인이 몫이다.

## 개정 이력

- 2026-12-04: 초안과 승인(Dave 결정).
