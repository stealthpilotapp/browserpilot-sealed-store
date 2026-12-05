// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import <Foundation/Foundation.h>

#import "TrafficCounter.h"
#import <bp/BPSealedABI.h>

#import <algorithm>

// The counting points' Foundation side: what a finished task or a WebSocket message carried, read here so a
// change of what is counted is the core's, not a recompile of the WebKit files that call it.

static uint64_t bpNonNegative(int64_t count)
{
    return static_cast<uint64_t>(std::max<int64_t>(0, count));
}

void bp_sealed_traffic_add_metrics(uint64_t session, void* task, void* metrics)
{
    if (!task || !metrics)
        return;
    NSURLSessionTask *finished = (__bridge NSURLSessionTask *)task;
    NSURLSessionTaskMetrics *collected = (__bridge NSURLSessionTaskMetrics *)metrics;
    // A WebSocket's messages are counted as they pass (bp_sealed_traffic_add_message); its task carries the handshake.
    bool webSocket = [finished isKindOfClass:NSURLSessionWebSocketTask.class];
    uint64_t down = 0;
    uint64_t up = 0;
    for (NSURLSessionTaskTransactionMetrics *transaction in collected.transactionMetrics) {
        if (transaction.resourceFetchType != NSURLSessionTaskMetricsResourceFetchTypeNetworkLoad)
            continue;
        down += bpNonNegative(transaction.countOfResponseHeaderBytesReceived) + (webSocket ? 0 : bpNonNegative(transaction.countOfResponseBodyBytesReceived));
        up += bpNonNegative(transaction.countOfRequestHeaderBytesSent) + (webSocket ? 0 : bpNonNegative(transaction.countOfRequestBodyBytesSent));
    }
    BP::TrafficCounter::add(session, down, up, BP::TrafficCounter::currentHour());
}

void bp_sealed_traffic_add_message(uint64_t session, void* message)
{
    if (!message)
        return;
    NSURLSessionWebSocketMessage *received = (__bridge NSURLSessionWebSocketMessage *)message;
    uint64_t size = received.type == NSURLSessionWebSocketMessageTypeString ? [received.string lengthOfBytesUsingEncoding:NSUTF8StringEncoding] : received.data.length;
    BP::TrafficCounter::add(session, size, 0, BP::TrafficCounter::currentHour());
}
