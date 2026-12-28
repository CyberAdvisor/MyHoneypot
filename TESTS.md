# Testing from the Mac

Every command goes in the Mac's Terminal. None needs admin rights on the Mac. They use `pi@192.168.1.50`; change it if your Pi is different.

## 0. A restart undoes an unconfirmed install (once, before you confirm)

Do this after install step 3, instead of confirming:

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 sudo reboot
```

Wait 3 minutes, then:

```
cd ~/Downloads/honeypot
ssh pi@192.168.1.50 'hostname; ls /opt/honeypot'
```

You should see the Pi's original name, then `No such file or directory`. Now install again, and confirm this time.

**As expected / Skip**

## 1. All the main checks at once

```
cd ~/Downloads/honeypot
./mac-test.sh pi@192.168.1.50
```

You should see `pass` on 22 lines, then `All tests passed.`

**As expected / Skip**

## 2. Alerts arrived

Do this after setting up email (README, install step 5). Look at your email. Test 1 should have caused two alerts, not dozens: **Decoy touched** and **Port scan**, both naming your Mac's IP and MAC address. You also get **SSH sign-in**, because the test signs in to the Pi, and **More SSH sign-ins** about 10 minutes later. About 15 minutes after the first alert, one **Still active** summary follows.

**As expected / Skip**

## 3. Your web page

If you made the Apple Shortcut (README, "The Apple Shortcut"), run that. Otherwise:

```
cd ~/Downloads/honeypot
ssh -N -L 8080:127.0.0.1:8080 -p 22022 pi@192.168.1.50
```

It prints nothing and keeps running. Open http://localhost:8080 in your browser. You should see Decoys, Scan detection, Sign-in watch and Alerts all "running", Device scanning "off" unless you turned it on, and your test events, with the made-up username and password from test 1. Press Control-C in Terminal when finished.

**As expected / Skip**

## 4. It survives a restart

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 sudo reboot
```

Wait 2 minutes, then:

```
cd ~/Downloads/honeypot
./mac-test.sh pi@192.168.1.50
```

You should again see `All tests passed.`

**As expected / Skip**

## 5. A stopped part is reported

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 'sudo systemctl stop honeypot-scan; echo Waiting 4 minutes; sleep 240; sudo systemctl start honeypot-scan'
```

You should be emailed **Part stopped** within about 4 minutes, then **Recovered**.

**As expected / Skip**

## 6. Other networks (only if installed with --vlan)

Do this for each one. IoT is the example. First list the Pi's addresses on them:

```
cd ~/Downloads/honeypot
ssh -p 22022 pi@192.168.1.50 'ip -4 -br addr | grep hp-vlan'
```

Join the Mac to that network's Wi-Fi. In this command, replace `192.168.20.X` with the Pi's address on it:

```
cd ~/Downloads/honeypot
nc -z -G 3 192.168.20.X 21
```

It should say `succeeded`, and an alert should name the Mac's address on that network. Then rejoin your normal Wi-Fi.

**As expected / Skip**

## 7. Device scanning (only if you want to use it)

Open your web page as in test 3. Press "Turn on..." beside "Device scanning: off", then "Turn on". Within 2 minutes the Devices page should list your devices, and **Device scanning started** should arrive by email.

Then turn off Wi-Fi on a phone that is not on the list, turn it on again, and wait for the next scan. **New or returning device** should arrive (**New device** if the phone's private address is off). A phone already on the list causes no email.

**As expected / Skip**

## 8. Usage count

On your web page, press "Turn off..." beside "Usage count: on", then "Turn off". It should say **Usage count: off**. If you want to be counted, turn it on again the same way.

**As expected / Skip**

## 9. Stopping alerts

On the Devices page, type your Mac's IP address under "Alerts stopped for" and press "Stop alerts...", then "Stop alerts". **Alerts stopped for** your Mac should arrive by email. Run test 1 again: its events appear in the log, but no **Decoy touched** or **Port scan** email comes. Then press "Restart alerts" beside it, and **Alerts restarted for** your Mac should arrive.

**As expected / Skip**
