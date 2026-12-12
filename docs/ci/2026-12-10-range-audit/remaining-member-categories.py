from pathlib import Path
import json,collections,tarfile,subprocess
root=Path(__file__).resolve().parents[3]
snapshot='950be9269b4be5ab9fff20a90a868075813ff83d'
with tarfile.open(Path(__file__).resolve().parent/'member-range-fields.tar.gz') as archive:
 rows=json.loads(archive.extractfile('member-range-fields/member-sites.json').read())['remaining']
 inventory=set(archive.extractfile('member-range-fields/inventories/integer-arithmetic.txt').read().decode().splitlines())
sources={}
def source(path):
 if path not in sources:sources[path]=subprocess.check_output(['git','show',snapshot+':'+path],cwd=root,text=True).splitlines()
 return sources[path]
A='解析游标和语法嵌套';B='编译 guard 回滚';C='异步 I/O、引用和在途生命周期';D='资源池、缓存和就绪堆';E='指标、执行统计和运行预算';F='代次、令牌和状态序号';G='健康检查阈值计数';H='验证器和测试模型计数';I='编译器容器与模块元数据';J='协议头、JSON 和压缩表';K='路由结构、认证与策略表';L='其他固定表、输出长度与顺序索引'
def classify(r):
 p,o,f=r['path'],r['operand'],r['function']
 if (p=='src/compiler/parser.cc' and o in ['pos','parser->arm_body_dot_stop_depth']) or (p=='src/nginx/parser.cc' and o=='pos_') or (p=='include/rut/runtime/json.h' and o=='p'):return A
 if o=='route->guards.len':return B
 if any(x in o for x in ['generation','handler_gen','yield_timer_gen','epoch','episode','sequence','next_token']) or o in ['r.gen','next_order','c.call_state','downstream_completed_request_count']:return F
 if o in ['h->fails','h->passive_successes','h->active_successes','h->active_failures']:return G
 if any(x in p for x in ['slice_pool.h','slab_pool.h','upstream_pool.h','node_pool.h']) or o in ['free_top','bulk_free_top','n4_pool_len_','n16_pool_len_','n48_pool_len_','n256_pool_len_','ready_head'] or 'RegexScratchCache' in f or (p=='include/rut/runtime/epoll_event_loop.h' and o=='size'):return D
 if any(x in o for x in ['pending_ops','pending_cancel_count','pending_free_count','pending_local_mutation_count','mutation_pending_count','active_scans','response_read_batch_pin_count','response_read_batch_owner_count','_retry_count','deferred_relay_read_count']) or o in ['pending','refs','depth','h.grpc.active','recv_rearm_count','pending_count','pending_streak','relay_admissions','reservation.count','c.nstreams','conn.pipeline_depth','conn.req_client_connection_count','conn.upstream_attempts','deferred_accept_count','frame->http_calls_started','downstream_recv_terminal_out_of_range_windows','downstream_recv_terminal_window_count']:return C
 if any(x in p for x in ['verifier.h','verifier.cc']):return H
 if o.startswith('metrics->'):return E
 if p in ['include/rut/runtime/metrics.h','include/rut/runtime/traffic_replay.h'] or o.startswith('study_') or '->study_' in o or o.startswith('idle_trim_') or o in ['relay_budget_calls','connections_total','connections_closed','syslog_send_failures_'] or 'summary.' in o or 'out.replay.' in o or 'out.harness.' in o or o in ['result.semantic_events','result.backend_completions','result.yield_count']:return E
 if any(x in p for x in ['verifier.h','verifier.cc','src/harness/','include/rut/harness/']):return H
 if '/compiler/' in p:return I
 if p in ['include/rut/runtime/json.h','src/runtime/http_parser.cc','src/runtime/http2_conn.cc','src/runtime/ws_h2.cc','src/runtime/hpack.cc','src/runtime/http_tokens.cc'] or o=='c->req_header_override_count':return J
 if any(x in p for x in ['route_table.','route_art.','route_trie.','rate_limit_key_spec.h','es256_policy.cc','rs256_policy.cc','remote_jwks.cc','consumer_registry.cc']):return K
 return L
for r in rows:
 r['category']=classify(r)
 assert any(line.startswith(r['current_site']+': ') for line in inventory),r['current_site']
 path,n,c=r['current_site'].rsplit(':',2)
 assert source(path)[int(n)-1][int(c)-1:].startswith(r['operator']),r['current_site']
assert len({r['current_site'] for r in rows})==499
assert sum(r['operator']=='++' for r in rows)==401 and sum(r['operator']=='--' for r in rows)==98
summary={}
for c in [A,B,C,D,E,F,G,H,I,J,K,L]:
 rs=[r for r in rows if r['category']==c];summary[c]={'total':len(rs),'++':sum(r['operator']=='++' for r in rs),'--':sum(r['operator']=='--' for r in rs)}
assert sum(c['total'] for c in summary.values())==499
print(json.dumps({'snapshot_commit':snapshot,'summary':summary,'sites':rows},ensure_ascii=False,indent=2))
