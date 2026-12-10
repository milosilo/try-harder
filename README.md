# TRY HARDER: A Cybersecurity Retro Game for OSCP Preparation

![Try Harder](https://i.redd.it/ehj3ouxi2ulb1.png)

## Table of Contents

1. [Introduction](#introduction)
2. [Objective](#objective)
3. [Features](#features)
4. [Installation](#installation)
5. [How to Play](#how-to-play)
6. [Game Mechanics](#game-mechanics)
7. [Mission Contents](#mission-contents)
8. [Contribution](#contribution)
9. [License](#license)
10. [Credits](#credits)

---

## Introduction

"Try Harder" is a cybersecurity retro game created by [milosilo](https://milosilo.com). It is designed to simulate 100 real-world scenarios that will help you prepare for the Offensive Security Certified Professional (OSCP) exam, all while offering an immersive experience and retro aesthetic. Enter Real commands correctly, move to the next host, and get a point. Can you get all 144?

---

## Objective

The primary goal is to provide a comprehensive training environment for aspiring cybersecurity professionals and enthusiasts. The game is particularly aimed at those preparing for the OSCP exam, as it covers various tactics, techniques, and procedures (TTPs) you'll need to master for the test.

---

## Features

- **Immersive Storyline**: A compelling narrative that simulates real-life penetration testing scenarios.
- **Real-Life Commands**: Use actual pen-testing commands to solve puzzles and complete missions.
- **Safety First**: A secure, simulated lab environment to practice without risks.
- **Progress Tracking**: Your progress is saved, so you can continue from where you left off.
- **Retro Theme**: The game features a classic retro look, reminiscent of vintage computer games.

---

## Installation

```bash
git clone https://github.com/milosilo/try-harder.git
cd try-harder
pip install colorama
python3 try_harder.py
```

---

## How to Play

### Main Menu

1. **Start Game**: Press Enter to start or resume your game.
2. **Study Mode**: Type `study`, pick any host, and practice it. A wrong answer (or typing `answer`) shows the correct command, the task and the hint. Study mode never changes your saved progress or points.
3. **Reset Game**: Type `reset` (and confirm with `yes`) to erase your progress and start anew.

### Gameplay

- Follow on-screen prompts and instructions.
- Use real-life commands to interact with the environment and solve challenges.

---

## Game Mechanics

- **Hosts**: 144 hosts (100 original + 3 restored bonus + 41 added for full OSCP command-line tool coverage: SMB/NFS/SMTP/SNMP enum, directory and vhost fuzzing, Active Directory attacks, hash cracking, privilege-escalation enumeration, pivoting/tunneling and file transfer).
- **Saving**: Your host and points are saved after every host you clear.
- **Points**: Points are awarded for successful activities and are displayed in cyan.
- **Commands**: Real-life pen-testing commands are required for interaction.

---

## Mission Contents

The game consists of 144 different hosts, each teaching a unique aspect of penetration testing. The missions cover a wide array of OSCP exam topics including but not limited to:

- Information Gathering
- Exploitation
- Post-Exploitation
- Privilege Escalation
- Client-Side Attacks
- Web Application Attacks

---

## Contribution

Contributions are welcomed! Feel free to submit pull requests.

---

## License

This project is under the MIT License.

---

## Credits

- Created by: [milosilo.com](https://milosilo.com)
- Twitter: [@milosilo_hacks](https://twitter.com/milosilo_hacks)

