namespace BatterMC.Protocol;

/// <summary>What the far end reports about our packets. Counters run from the start and wrap at 32 bits.</summary>
public readonly record struct HoleReport(
    uint Clock, uint Highest, uint Received, uint Bytes, uint Echo, uint Held, uint Delay, uint Restored, uint Gone);

/// <summary>
/// From the far end's reports: how much repair traffic the path needs, and how much it can carry.
///
/// Repairing losses below QUIC hides them from its congestion control, which is the point on a path
/// that loses packets at any speed. It is only acceptable while somebody still notices when the
/// path is really full, and that is this class. Two signs count: a queue building up (the delay
/// stays above its minimum), and loss that grows with the rate (a policer, a queue too short to be
/// seen in the delay). Without either there is no limit at all, so a fast network is never slowed.
/// </summary>
public sealed class HoleRate
{
    public const double Unlimited = double.PositiveInfinity;

    private const double QueueHigh = 0.040, QueueLow = 0.015;
    private const double Floor = 60_000;            // bytes/s; whoever sends less is not what fills the path
    private const double DelayMemory = 30;          // seconds a minimum delay is trusted
    private const int LossBlock = 200;              // packets per loss measurement, over at least LossTime
    private const double LossTime = 0.1;
    private const double PriorLoss = 0.08;          // assumed until measured: the handshake is worth protecting

    private readonly record struct Sample(double At, uint Clock, uint Highest, uint Received, uint Bytes);
    private readonly List<Sample> _samples = [];

    private uint _origin;                           // first reported delay, to keep the numbers small
    private bool _started;
    private double _baseNow = double.MaxValue, _baseBefore = double.MaxValue, _baseSince;
    private int _slow;                              // reports in a row with a queue
    private double _lowered = double.NegativeInfinity, _limitedSince, _queueThen, _capacity;
    private double _lastTrouble = double.NegativeInfinity;
    private double _peak;                           // most that arrived without a queue lately

    private Sample _blockStart;
    private double _usual = -1;                     // loss at rates the path carries
    private double _excessAt;                       // loss when it was taken for overload
    private double _before;                         // the limit until then
    private bool _excess;
    private int _high;                              // measurements in a row above the usual loss
    private double _fine;                           // fastest we sent lately with no more than the usual loss
    private double _through;                        // arrival rate of the last measurement
    private long _clean = 0;                        // packets since the last loss
    private double _lastLoss;
    private uint _goneBefore, _sourcesBefore;
    private double _boost = 1;

    /// <summary>Bytes per second the hole may carry, or <see cref="Unlimited"/>.</summary>
    public double Limit { get; private set; } = Unlimited;

    public double Rtt { get; private set; }

    /// <summary>Seconds packets currently wait in the network.</summary>
    public double Queue { get; private set; }

    /// <summary>Share of our packets that is lost (smoothed).</summary>
    public double Loss { get; private set; } = PriorLoss;

    /// <summary>Bytes per second that arrived lately.</summary>
    public double Delivered { get; private set; }

    /// <summary>Repair packets per packet.</summary>
    public double RepairShare { get; private set; } = Share(PriorLoss, 1) + Extra;

    /// <summary>
    /// More repairs while little is sent. They cost next to nothing there, and that is when a loss
    /// hurts most: QUIC starts every transfer with a small window, and one loss it notices then
    /// ends the quick growth (measured at 208 ms: 1 MB in 7 s instead of 1.5 s).
    /// </summary>
    private const double Extra = 0.3, ExtraUntil = 500_000; // bytes/s

    /// <summary>
    /// Any code needs loss/(1-loss); the rest buys speed (a lost packet is back after a few more
    /// packets, not after a hundred) and room for runs of loss.
    /// </summary>
    private static double Share(double loss, double boost) => Math.Min(0.9, (0.04 + 2.6 * loss) * boost);

    public void On(in HoleReport report, double now, double sentAt, uint sources)
    {
        var rtt = now - sentAt - report.Held / 10000.0;
        if (rtt is > 0 and < 10) Rtt = Rtt == 0 ? rtt : rtt < Rtt ? rtt : Rtt + (rtt - Rtt) * 0.1;
        if (!_started)
        {
            _started = true;
            _origin = report.Delay;
            _baseSince = now;
            _samples.Add(new Sample(now, report.Clock, 0, 0, 0) with { Clock = report.Clock - 1000 });
            _blockStart = _samples[0];
            _lastLoss = now;
        }
        else if ((int)(report.Clock - _samples[^1].Clock) <= 0) return; // overtaken by a newer one

        var elapsed = Math.Min(0.2, now - _samples[^1].At);
        var sample = new Sample(now, report.Clock, report.Highest, report.Received, report.Bytes);
        _samples.Add(sample);
        while (_samples.Count > 2 && now - _samples[1].At > 2) _samples.RemoveAt(0);
        Delivered = Speed(sample, 0.25);

        MeasureQueue((int)(report.Delay - _origin) / 10000.0, now);
        MeasureLoss(sample, report, sources, now);
        _peak = Queue < QueueLow ? Math.Max(Delivered, _peak * Math.Exp(-elapsed / 20)) : _peak;
        Steer(now, elapsed);
    }

    /// <summary>Arrival rate over the last <paramref name="span"/> seconds, on the far end's clock.</summary>
    private double Speed(in Sample last, double span)
    {
        var from = _samples[0];
        for (var i = _samples.Count - 2; i >= 0; i--)
            if (last.Clock - _samples[i].Clock >= span * 10000) { from = _samples[i]; break; }
        var seconds = (last.Clock - from.Clock) / 10000.0;
        return seconds > 0.01 ? (last.Bytes - from.Bytes) / seconds : 0;
    }

    private void MeasureQueue(double delay, double now)
    {
        if (now - _baseSince > DelayMemory)
        {
            _baseBefore = _baseNow;
            _baseNow = delay;
            _baseSince = now;
        }
        _baseNow = Math.Min(_baseNow, delay);
        Queue = delay - Math.Min(_baseNow, _baseBefore);
        _slow = Queue > QueueHigh ? _slow + 1 : 0;
    }

    private void MeasureLoss(in Sample sample, in HoleReport report, uint sources, double now)
    {
        var expected = (int)(sample.Highest - _blockStart.Highest);
        var arrived = (int)(sample.Received - _blockStart.Received);
        var seconds = now - _blockStart.At;
        if ((expected < LossBlock || seconds < LossTime) && !(seconds > 2 && expected >= 20)) return;
        var loss = Math.Clamp(1 - arrived / (double)expected, 0, 1);
        var rate = (sample.Bytes - _blockStart.Bytes) / Math.Max(seconds, 0.01) / Math.Max(0.1, 1 - loss);
        var begun = _blockStart.At;
        _blockStart = sample;

        if (loss > 0) { _clean = 0; _lastLoss = now; }
        else _clean += expected;

        if (_usual < 0) _usual = Math.Min(loss, 0.09);
        // Learned quickly downwards and slowly upwards, and never from a measurement under suspicion:
        // otherwise a path that is too full for long enough would pass for a bad one.
        var fast = 1 - Math.Exp(-seconds / 3);
        var slow = 1 - Math.Exp(-seconds / 10);
        // More than usual, at a rate worth looking at: the path may be full without showing a queue.
        // But losses come in clusters, so once is chance; at a rate that worked a moment ago it is the
        // path's own; and while more and more arrives there is room.
        var through = rate * (1 - loss);
        var high = loss > _usual * 1.5 + 0.04 && rate > 125_000 && expected >= LossBlock;
        _high = high ? _high + 1 : 0;
        var more = _high >= 2 && rate > 1.1 * _fine && through < 1.25 * _through || _high >= 6;
        _through = through;
        _fine *= Math.Exp(-seconds / 10);
        if (!high) _fine = Math.Max(_fine, rate);
        if (more && !_excess)
        {
            _excess = true;
            _before = Limit;
            Slower(loss, sample, now);
        }
        else if (_excess && begun > _lowered + Rtt + 0.05)
        {
            // this measurement shows what the lower rate did
            if (loss <= _usual * 1.2 + 0.03) _excess = false;   // it helped: it was the rate
            else if (loss > 0.7 * _excessAt)
            {
                // it did not: the path is just like that now, and going slower only costs speed
                _excess = false;
                _usual = loss;
                _capacity = Math.Max(_capacity, _before / 0.95);
                Limit = _before;
            }
            else Slower(loss, sample, now);
        }
        else if (!_excess && !high) _usual += (loss - _usual) * (loss < _usual ? fast : slow);

        // overload is answered by slowing down, not by more repairs
        var seen = _excess ? Math.Min(loss, _usual) : loss;
        Loss += (seen - Loss) * (1 - Math.Exp(-expected / 600.0));

        // losses that got through although the path is not full: this pattern needs more than the rule says
        var gone = (int)(report.Gone - _goneBefore);
        var passed = (int)(sources - _sourcesBefore);
        _goneBefore = report.Gone;
        _sourcesBefore = sources;
        if (passed > 0 && gone > passed / 1000.0 && !_excess && Queue < QueueHigh) _boost = Math.Min(2, _boost * 1.15);
        else _boost = Math.Max(1, _boost * 0.99);

        RepairShare = _clean >= 2000 && now - _lastLoss > 30 ? 0
            : Share(Loss, _boost) + (Loss > 0.02 && !_excess ? Extra * Math.Max(0, 1 - Delivered / ExtraUntil) : 0);
    }

    private void Slower(double loss, in Sample sample, double now)
    {
        _excessAt = loss;
        Lower(Speed(sample, 0.3), now);
    }

    private void Lower(double capacity, double now)
    {
        if (capacity < Floor && double.IsPositiveInfinity(Limit)) return;
        // Little was being sent, so little arrived: that says nothing about what the path carries. Go
        // down from the most it carried lately instead, step by step if the queue stays.
        if (capacity < 0.5 * _peak) capacity = _peak *= 0.7;
        _capacity = Math.Max(Floor, capacity);
        if (double.IsPositiveInfinity(Limit)) _limitedSince = now;
        Limit = Math.Max(Floor, Math.Min(Limit, _capacity * 0.8));
        _lowered = _lastTrouble = now;
        _queueThen = Queue;
    }

    private void Steer(double now, double elapsed)
    {
        if (_slow >= 2)
        {
            _lastTrouble = now;
            if (now - _lowered < Math.Max(0.1, Rtt) + 0.1) return; // the last step is not visible yet
            if (Limit < Unlimited && now - _limitedSince > Math.Max(1.5, 5 * Rtt) && Queue > 0.75 * _queueThen
                && Delivered < 0.9 * _capacity)
            {
                // sending well below what arrived before and the delay stays: another route, not a queue
                _baseNow = _baseNow + Queue;
                _baseBefore = double.MaxValue;
                _baseSince = now;
                _slow = 0;
                return;
            }
            Lower(Delivered, now);
            return;
        }
        if (double.IsPositiveInfinity(Limit) || Queue > QueueLow || _excess) return;
        // more arrives than it was thought to carry, and without a queue
        if (_high == 0) _capacity = Math.Max(_capacity, Delivered);
        if (now - _lowered < Rtt) return;
        // the queue is gone: back to what the path carried, then feel for more, slowly at first
        if (Limit < 0.95 * _capacity) Limit = 0.95 * _capacity;
        else Limit *= Math.Exp(elapsed * (Limit < 1.15 * _capacity ? 0.2 : 1.2));
        if (now - _lastTrouble > 3 && Limit > 3 * Math.Max(Delivered, Floor)) Limit = Unlimited;
    }
}
