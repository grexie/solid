/**
 * @moduleName net
@packageDescription
@module net*/

/*
 * Solide JavaScript Engine
 * 
 * Copyright (C) 2010 - 2023 Grexie
 * All Rights Reserved
 */

  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 3 @column 0 */
declare module "net" {
  import type { Socket, Net, SocketAddress } from "net";

  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 187 @column 0 */
  class HostNetOptions {
  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 96 @column 0 */
  connect(  ): Socket;
  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 151 @column 0 */
  listen(  ): Socket;
  }
  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 198 @column 0 */
  function createHostNet(  ): Net;
  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 209 @column 0 */
  class HostSocketOptions {
  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 231 @column 0 */
  localAddress(  ): Socket;
  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 240 @column 0 */
  remoteAddress(  ): SocketAddress;
  /** @filename Users/tim/src/grexie/solid/pkg/runtime/net/host.go @line 249 @column 0 */
  final(  ): void;
  }
}
